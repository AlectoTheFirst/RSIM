use rsim_inventory::{Db, authority::peer::Principal, installation::channel};
use std::os::unix::{fs::PermissionsExt, net::UnixListener};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Services {
    database: String,
    ca: PathBuf,
    bindings: Vec<Binding>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Binding {
    socket: PathBuf,
    uid: u32,
    channel: Kind,
    approvals: Option<rsim_inventory::installation::approvals::Approvals>,
    principal: Principal,
}

#[derive(Deserialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
enum Kind {
    Approval,
    Identity,
    Lease,
    Control,
}

impl Services {
    fn database(&self) -> Option<Db> {
        let config = self.database.parse::<tokio_postgres::Config>().ok()?;
        if config.get_user() != Some("rsim_authority")
            || config.get_password().is_some()
            || config.get_ssl_mode() != tokio_postgres::config::SslMode::Require
            || self.bindings.is_empty()
            || self.bindings.len() > 32
        {
            return None;
        }
        let ca = private_file(&self.ca)?;
        Db::new(&self.database, Some(std::str::from_utf8(&ca).ok()?)).ok()
    }

    fn assess_rollback(
        &self,
        journal: &mut Journal,
    ) -> Option<rsim_inventory::installation::cutover::rollback::RecoveryPath> {
        use rsim_inventory::installation::cutover::rollback;
        let db = self.database()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        let input = Path::new("/run/rsim/conversion");
        let assessment =
            serde_json::from_slice(&private_file(&input.join("rollback.json"))?).ok()?;
        let sig = private_file(&input.join("rollback.sig"))?;
        rt.block_on(rollback::assess(&db, journal, &assessment, &sig))
            .ok()
    }
    fn conversion(&self, journal: &mut Journal, reconcile: bool) -> Option<()> {
        use rsim_inventory::{installation::cutover, security::ChangeKind};
        let db = self.database()?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        if reconcile {
            let pending = journal.pending()?;
            if journal.next_denial().is_some()
                || pending.kind != ChangeKind::Publish
                || pending.predecessor != journal.head()
                || pending.predecessor.publication.revision != 0
            {
                return None;
            }
            rt.block_on(rsim_inventory::publication::reconcile_publication(
                &db, journal, pending,
            ))
            .ok()?;
            return Some(());
        }
        let input = Path::new("/run/rsim/conversion");
        let order: cutover::Order =
            serde_json::from_slice(&private_file(&input.join("order.json"))?).ok()?;
        let signature = private_file(&input.join("order.sig"))?;
        let data = if order.step == cutover::Step::Import {
            bounded_file(&input.join("candidate.json"), cutover::LIMIT as u64)?
        } else {
            Zeroizing::new(Vec::new())
        };
        rt.block_on(cutover::apply(&db, journal, &order, &signature, &data))
            .ok()
    }
    fn reconcile_identity(&self, mut journal: Journal) -> Option<()> {
        use rsim_inventory::security::ChangeKind;
        let pending = journal.pending()?;
        if journal.next_denial().is_some()
            || pending.predecessor != journal.head()
            || !matches!(
                pending.kind,
                ChangeKind::Grant | ChangeKind::Denial | ChangeKind::CloseEnrollment
            )
        {
            return None;
        }
        let db = self.database()?;
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .ok()?;
        runtime
            .block_on(rsim_inventory::installation::reconcile_identity(
                &db,
                &mut journal,
            ))
            .ok()?;
        (journal.pending().is_none() && journal.head() == pending.successor).then_some(())
    }

    fn listen(self, journal: Journal, keys: authority::ControlKeys) -> Option<()> {
        let db = self.database()?;
        let runtime = Arc::new(
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .ok()?,
        );
        let journal = Arc::new(Mutex::new(journal));
        let mut listeners = Vec::new();
        // Signer pins come from the separate approval listener. Never
        // accept a verifier chosen by the API or by an interactive client.
        let mut policies = self
            .bindings
            .iter()
            .filter(|b| matches!(b.channel, Kind::Approval))
            .filter_map(|b| b.approvals.as_ref());
        let policy = policies.next().cloned();
        if policies.next().is_some() {
            return None;
        }
        for mut binding in self.bindings {
            if matches!(binding.channel, Kind::Identity) {
                binding.approvals = policy.clone();
            }
            if binding.uid == 0
                || !binding.socket.is_absolute()
                || matches!(binding.channel, Kind::Identity)
                    && binding.principal.service != "rsim_api"
                || matches!(binding.channel, Kind::Control | Kind::Approval)
                    && binding.principal.service != "rsim_authority"
            {
                return None;
            }
            let listener = UnixListener::bind(&binding.socket).ok()?;
            std::fs::set_permissions(&binding.socket, std::fs::Permissions::from_mode(0o660))
                .ok()?;
            listeners.push((listener, binding));
        }
        let (done, wait) = std::sync::mpsc::channel::<()>();
        for (listener, binding) in listeners {
            let done = done.clone();
            let runtime = runtime.clone();
            let db = db.reopen();
            let journal = journal.clone();
            std::thread::Builder::new()
                .spawn(move || {
                    for next in listener.incoming() {
                        let Ok(mut stream) = next else { break };
                        let Ok(uid) = rsim_inventory::pilot::peer_uid(&stream) else {
                            continue;
                        };
                        if uid != binding.uid {
                            continue;
                        }
                        let limit = Some(Duration::from_secs(2));
                        if stream.set_read_timeout(limit).is_err()
                            || stream.set_write_timeout(limit).is_err()
                        {
                            continue;
                        }
                        let _ = binding.handle(&mut stream, &runtime, &db, &journal, keys);
                    }
                    let _ = done.send(());
                })
                .ok()?;
        }
        drop(done);
        let _ = wait.recv();
        None
    }
}
impl Binding {
    fn handle(
        &self,
        stream: &mut (impl Read + Write),
        runtime: &tokio::runtime::Runtime,
        db: &Db,
        journal: &Mutex<Journal>,
        keys: authority::ControlKeys,
    ) -> Option<()> {
        match self.channel {
            Kind::Approval => {
                let request = channel::read(stream).ok()?;
                let answer = {
                    let mut j = journal.lock().ok()?;
                    runtime
                        .block_on(self.approvals.as_ref()?.apply(db, &mut j, &request))
                        .ok()?
                };
                authority::write_frame(stream, &answer).ok()
            }
            Kind::Identity => {
                let request = channel::read(stream).ok()?;
                let answer = {
                    let mut j = journal.lock().ok()?;
                    runtime
                        .block_on(channel::exchange_with_approvals(
                            db,
                            &mut j,
                            &request,
                            self.approvals.as_ref(),
                        ))
                        .ok()?
                };
                channel::write(stream, &answer).ok()
            }
            Kind::Control | Kind::Lease => {
                let request = authority::read_frame(stream).ok()??;
                let response = {
                    let mut j = journal.lock().ok()?;
                    match self.channel {
                        Kind::Control => j.exchange(keys, &request),
                        Kind::Lease => {
                            runtime.block_on(self.principal.exchange(db, &mut j, &request))
                        }
                        Kind::Identity | Kind::Approval => return None,
                    }
                };
                authority::write_frame(stream, response.as_deref().unwrap_or(&[0xf6])).ok()
            }
        }
    }
}
