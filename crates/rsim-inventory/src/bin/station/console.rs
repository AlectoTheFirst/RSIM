use super::*;
use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use std::io::{ErrorKind, Write};

const REVIEW_LIMIT: Duration = Duration::from_secs(90);

// A reviewer may disconnect while waiting for the next prompt. Only an
// inspection can be discarded. Losing the approval channel is still fatal.
fn display(socket: &mut UnixStream, details: &[u8]) -> Option<()> {
    let mut frame = Vec::new();
    write_frame(&mut frame, details).ok()?;
    match socket.write_all(&frame) {
        Ok(()) => Some(()),
        Err(e) if matches!(e.kind(), ErrorKind::BrokenPipe | ErrorKind::ConnectionReset) => {
            Some(())
        }
        Err(_) => None,
    }
}

#[derive(clap::Args)]
pub(super) struct Console {
    #[arg(long)]
    socket: PathBuf,
    #[arg(long)]
    station_uid: u32,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn prompt(challenge: &[u8; 32], anchor: Anchor, packet: &[u8]) -> Option<Vec<u8>> {
    let (&action, body) = packet.get(48..)?.split_first()?;
    let request = if action == 10 {
        // Only the operation, isolation identity and checkpoint are for review.
        body.get(..72)?
    } else {
        body
    };
    serde_json::to_vec(&serde_json::json!({
        "challenge": hex(challenge),
        "operator_config":hex(&packet[..32]),
        "operation":hex(&packet[32..48]),
        "position":anchor.checkpoint.position,
        "checkpoint":hex(&anchor.checkpoint.digest),
        "input":hex(&anchor.input),
        "action":action,
        "request":hex(request),
        "digest":hex(&sha256(packet)),
    }))
    .ok()
}

impl Station {
    pub(super) fn approval(&self, anchor: Anchor, packet: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let start = pilot::boottime()?;
        let mut nonce = [0; 32];
        SystemRandom::new().fill(&mut nonce).ok()?;
        let challenge = sha256(&[nonce.as_slice(), &anchor.bytes(), packet].concat());
        let details = prompt(&challenge, anchor, packet)?;
        loop {
            self.cfg.now()?;
            if pilot::boottime()?.checked_sub(start)? >= REVIEW_LIMIT {
                return None;
            }
            let mut socket = match self.console.accept() {
                Ok((socket, _)) => peer(socket, self.cfg.reviewer_uid)?,
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(50));
                    continue;
                }
                _ => return None,
            };
            let reply = channel::read(&mut socket).ok()?;
            if reply.as_slice() == [0] {
                display(&mut socket, &details)?;
                continue;
            }
            if reply.first() != Some(&1)
                || reply.get(1..33)? != challenge
                || pilot::boottime()?.checked_sub(start)? >= REVIEW_LIMIT
            {
                return None;
            }
            self.cfg.now()?;
            let answer = Zeroizing::new(reply[33..].to_vec());
            write_frame(&mut socket, &challenge).ok()?;
            return Some(answer);
        }
    }
}

impl Console {
    fn open(&self) -> Option<UnixStream> {
        if !self.socket.is_absolute()
            || self.station_uid == 0
            || self.station_uid == rustix::process::geteuid().as_raw()
        {
            return None;
        }
        peer(UnixStream::connect(&self.socket).ok()?, self.station_uid)
    }

    pub(super) fn inspect(self) -> Option<()> {
        let mut socket = self.open()?;
        // The operator may still be opening its journal. This wait only affects
        // the CLI. The station checks the original challenge and operation clocks.
        socket.set_read_timeout(Some(REVIEW_LIMIT)).ok()?;
        write_frame(&mut socket, &[0]).ok()?;
        let data = read_frame(&mut socket).ok()??;
        let display: serde_json::Value = serde_json::from_slice(&data).ok()?;
        serde_json::to_writer_pretty(std::io::stdout().lock(), &display).ok()?;
        println!();
        Some(())
    }

    pub(super) fn approve(self, challenge: String, reply: Option<PathBuf>) -> Option<()> {
        if challenge.len() != 64 || !challenge.is_ascii() {
            return None;
        }
        let mut nonce = [0; 32];
        for (i, b) in nonce.iter_mut().enumerate() {
            *b = u8::from_str_radix(&challenge[2 * i..2 * i + 2], 16).ok()?;
        }
        let mut data = Zeroizing::new(Vec::with_capacity(15_000 + 33));
        data.push(1);
        data.extend_from_slice(&nonce);
        if let Some(path) = reply {
            let bytes = pilot::credential(&path).ok()?;
            if bytes.len() > 15_000 {
                return None;
            }
            data.extend_from_slice(&bytes);
        }
        let mut socket = self.open()?;
        socket.write_all(&(data.len() as u32).to_be_bytes()).ok()?;
        socket.write_all(&data).ok()?;
        let echo = read_frame(&mut socket).ok()??;
        if echo != nonce {
            return None;
        }
        println!("The station received the review. Check the operator checkpoint for completion.");
        Some(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disconnected_inspection_leaves_the_prompt_for_the_reviewer() {
        let (mut abandoned, first) = UnixStream::pair().unwrap();
        drop(first);
        let prompt = b"review";
        display(&mut abandoned, prompt).unwrap();
        let (mut station, mut reviewer) = UnixStream::pair().unwrap();
        display(&mut station, prompt).unwrap();
        assert_eq!(read_frame(&mut reviewer).unwrap().unwrap(), prompt);
    }
}
