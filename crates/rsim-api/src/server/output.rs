//! Bound both the HTTP body frames and the last write accepted by the kernel.
//! A buffered HTTP frame is never proof of a server handoff.
use bytes::Bytes;
use hyper::body::{Body, Frame, SizeHint};
use std::convert::Infallible;
use std::io::{self, ErrorKind};
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

const CHUNK: usize = 64 * 1024;

pub(super) struct Frames(pub(super) Bytes);

impl Body for Frames {
    type Data = Bytes;
    type Error = Infallible;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, Infallible>>> {
        let n = self.0.len().min(CHUNK);
        Poll::Ready((n != 0).then(|| Ok(Frame::data(self.0.split_to(n)))))
    }

    fn is_end_stream(&self) -> bool {
        self.0.is_empty()
    }

    fn size_hint(&self) -> SizeHint {
        SizeHint::with_exact(self.0.len() as u64)
    }
}

pub(super) trait Permit {
    fn check(&self) -> io::Result<()>;
    fn accepted(&self, n: usize);
}

#[cfg(target_os = "linux")]
impl Permit for rsim_inventory::lease::Lease {
    fn check(&self) -> io::Result<()> {
        self.check().map_err(|_| ErrorKind::PermissionDenied.into())
    }

    fn accepted(&self, n: usize) {
        self.record_handoff(n);
    }
}

// Existing handlers can only serve the old, unprotected data model.
pub(super) struct Legacy;

impl Permit for Legacy {
    fn check(&self) -> io::Result<()> {
        Ok(())
    }

    fn accepted(&self, _: usize) {}
}

pub(super) struct Socket<P>(pub(super) TcpStream, pub(super) P);

impl<P: Unpin> AsyncRead for Socket<P> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl<P: Permit + Unpin> AsyncWrite for Socket<P> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        let chunk = &bytes[..bytes.len().min(CHUNK)];
        loop {
            ready!(self.0.poll_write_ready(cx))?;
            self.1.check()?;
            match self.0.try_write(chunk) {
                Err(e) if e.kind() == ErrorKind::WouldBlock => continue,
                Ok(n) if n > 0 => {
                    self.1.accepted(n);
                    return Poll::Ready(Ok(n));
                }
                result => return Poll::Ready(result),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use http_body_util::BodyExt;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn frame_sizes_preserve_the_exact_length() {
        let mut frames = Frames(Bytes::from(vec![7; 2 * CHUNK + 1]));
        for expected in [CHUNK, CHUNK, 1] {
            let before = frames.size_hint().exact().unwrap();
            let frame = frames.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(frame.len(), expected);
            assert_eq!(frames.size_hint().exact(), Some(before - expected as u64));
        }
        assert!(frames.is_end_stream());
        assert!(frames.frame().await.is_none());
    }

    struct UntilFirstWrite(std::cell::Cell<usize>);

    impl Permit for UntilFirstWrite {
        fn check(&self) -> io::Result<()> {
            if self.0.get() != 0 {
                return Err(ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }
        fn accepted(&self, n: usize) {
            self.0.set(self.0.get() + n);
        }
    }

    #[tokio::test]
    async fn a_prior_check_does_not_authorize_another_write() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut peer = TcpStream::connect(listener.local_addr().unwrap())
            .await
            .unwrap();
        let mut writer = Socket(
            listener.accept().await.unwrap().0,
            UntilFirstWrite(0.into()),
        );
        let body = vec![3; 3 * CHUNK];
        writer.1.check().unwrap();
        let error = writer.write_all(&body).await.unwrap_err();
        assert_eq!(error.kind(), ErrorKind::PermissionDenied);
        let accepted = writer.1.0.get();
        assert!((1..=CHUNK).contains(&accepted));
        drop(writer);
        // Delivery can occur after revocation. Count it independently.
        let mut received = Vec::new();
        peer.read_to_end(&mut received).await.unwrap();
        assert_eq!(received, body[..accepted]);
    }

    #[derive(Clone)]
    struct Pause(std::sync::Arc<std::sync::atomic::AtomicBool>);

    impl Permit for Pause {
        fn check(&self) -> io::Result<()> {
            if self.0.load(std::sync::atomic::Ordering::Acquire) {
                return Err(ErrorKind::PermissionDenied.into());
            }
            Ok(())
        }

        fn accepted(&self, _: usize) {}
    }

    #[tokio::test]
    async fn revoked_during_handler_wait_discards_even_the_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        for revoke in [false, true] {
            let mut peer = TcpStream::connect(listener.local_addr().unwrap())
                .await
                .unwrap();
            let stream = listener.accept().await.unwrap().0;
            let permit = Pause(Default::default());
            peer.write_all(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
                .await
                .unwrap();
            let send =
                super::super::exchange(stream, permit.clone(), std::future::pending(), |_| async {
                    tokio::task::yield_now().await;
                    permit.0.store(revoke, std::sync::atomic::Ordering::Release);
                    Ok(super::super::Response {
                        status: 200,
                        headers: vec![],
                        body: vec![5; 2 * CHUNK + 1],
                    })
                });
            let mut response = Vec::new();
            let (result, delivered) = tokio::join!(send, peer.read_to_end(&mut response));
            if revoke {
                assert!(result.is_err());
                assert_eq!(delivered.unwrap(), 0);
            } else {
                result.unwrap();
                assert!(delivered.unwrap() > 2 * CHUNK + 1);
                assert!(response.starts_with(b"HTTP/1.1 200"));
                assert!(response.ends_with(&vec![5; 2 * CHUNK + 1]));
            }
        }
    }
}
