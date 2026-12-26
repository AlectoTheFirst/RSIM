use super::*;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The controller creates this context after fencing the live deployment and
/// binding the restored primary to a new recovery epoch.
pub struct Recovery<'a, 'p> {
    db: &'a Db,
    journal: &'a mut Journal,
    audit: &'a mut audit::Journal<'p>,
    isolation: [u8; 16],
    owner: [u8; 32],
}

pub struct RecoveryAccess {
    pub emergency: Secret,
    pub verifier: Secret,
}

#[cfg(target_os = "linux")]
pub mod link;

#[derive(Clone)]
pub struct Verification {
    #[cfg(target_os = "linux")]
    socket: Option<std::sync::Arc<std::os::unix::net::UnixStream>>,
    target: [u8; 32],
    current: AuthorityTuple,
    isolation: [u8; 16],
    expires: Duration,
    changes: tokio::sync::watch::Receiver<()>,
}
impl Verification {
    pub fn check(&self, target: &QueryTarget) -> Result<()> {
        #[cfg(target_os = "linux")]
        if let Some(socket) = &self.socket {
            link::connected(socket)?;
        }
        if self.target != target.digest()
            || self.changes.has_changed().map_err(lost)?
            || query::elapsed()? >= self.expires
        {
            return Err(Error::Forbidden);
        }
        Ok(())
    }
    pub fn authority(&self) -> AuthorityTuple {
        self.current
    }
    pub fn isolation(&self) -> [u8; 16] {
        self.isolation
    }
}

fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(lost)?
        .as_micros()
        .try_into()
        .map_err(lost)
}

impl<'a, 'p> Recovery<'a, 'p> {
    pub async fn new(
        db: &'a Db,
        journal: &'a mut Journal,
        audit: &'a mut audit::Journal<'p>,
        owner: [u8; 32],
    ) -> Result<Self> {
        let cfg = audit.config();
        let isolation = match cfg.namespace {
            audit::Namespace::Recovery(id) | audit::Namespace::Drill(id) => id,
            audit::Namespace::Emergency => return Err(Error::Forbidden),
        };
        let ctx = Context::fresh(db, journal, Namespace::Recovery(isolation)).await?;
        if ctx.before.state != State::Recovery
            || ctx.before.recovery_epoch != cfg.epoch
            || ctx.before.installation != cfg.key.installation
            || owner == [0; 32]
        {
            return Err(Error::Authority);
        }
        Ok(Self {
            db,
            journal,
            audit,
            isolation,
            owner,
        })
    }

    async fn context(&self) -> Result<Context> {
        Context::fresh(self.db, self.journal, Namespace::Recovery(self.isolation)).await
    }

    fn record(
        &mut self,
        ctx: &Context,
        action: u16,
        actor: [u8; 16],
        resource: Digest,
        phase: audit::Phase,
        reason: u16,
    ) -> Result<()> {
        self.audit
            .append(&audit::OfflineEvent {
                operation: ctx.op,
                actor: audit::ActorId(actor),
                resource,
                phase,
                action: 100 + action,
                permission: u16::from(phase != audit::Phase::Denial),
                reason,
                time_us: now()?,
            })
            .map_err(audit_error)?;
        Ok(())
    }

    fn deny<T>(&mut self, ctx: &Context, action: u16, reason: Error) -> Result<T> {
        self.record(
            ctx,
            action,
            [0; 16],
            Digest(random()?),
            audit::Phase::Denial,
            reason.http_status(),
        )?;
        Err(reason)
    }

    /// Last durable entry in this independent recovery or drill stream.
    pub fn checkpoint(&self) -> audit::Checkpoint {
        self.audit.checkpoint()
    }

    /// Reconcile the independent recovery stream after the verifier retires.
    pub async fn replay<S: audit::Receiver>(
        &mut self,
        worker: &mut audit::Delivery<S>,
        batch: u16,
    ) -> Result<()> {
        if !matches!(self.audit.config().namespace, audit::Namespace::Recovery(_))
            || self.audit.pending().next().is_some()
        {
            return Err(Error::Forbidden);
        }
        let end = self.audit.checkpoint().position;
        while self
            .audit
            .replay(worker, batch)
            .await
            .map_err(audit_error)?
            < end
        {}
        Ok(())
    }

    pub fn authority(&self) -> AuthorityTuple {
        self.journal.head()
    }

    pub fn approval_message(&self, target: &QueryTarget) -> [u8; 32] {
        let t = self.journal.head();
        hash(&[
            b"rsim.reset.v2\0",
            &t.installation.0,
            &t.primary.0,
            &t.recovery_epoch.to_be_bytes(),
            &t.authorization.digest.0,
            &t.publication.digest.0,
            &self.isolation,
            &target.digest(),
        ])
    }

    pub async fn reset(
        &mut self,
        target: &QueryTarget,
        signature: [u8; 64],
    ) -> Result<RecoveryAccess> {
        let mut ctx = self.context().await?;
        let message = self.approval_message(target);
        if let Err(e) = verify_approval(self.owner, &message, &signature) {
            return self.deny(&ctx, 14, e);
        }
        let access = RecoveryAccess {
            emergency: Secret::new()?,
            verifier: Secret::new()?,
        };
        let actor = ctx.before.primary.0;
        let emergency = proof(&ctx.before.installation.0, access.emergency.expose());
        let verifier = proof(&ctx.before.installation.0, access.verifier.expose());
        let transition = ctx.transition(14, actor, &[&message, &emergency, &verifier])?;
        self.record(&ctx, 14, actor, transition.change, audit::Phase::Intent, 0)?;
        self.journal.prepare(transition)?;
        let tx = bounded(&mut ctx.client).await?;
        tx.query_one(
            "SELECT public.reset_identity($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9)",
            &[
                &ctx.expected,
                &&ctx.op.0[..],
                &&actor[..],
                &&self.isolation[..],
                &&self.owner[..],
                &&emergency[..],
                &&verifier[..],
                &&target.digest()[..],
                &&transition.change.0[..],
            ],
        )
        .await
        .map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        reconcile_identity(self.db, self.journal).await?;
        self.record(
            &ctx,
            14,
            actor,
            transition.change,
            audit::Phase::Completed,
            0,
        )?;
        Ok(access)
    }

    /// The verifier is restricted to the approved action, body and snapshot.
    pub async fn verify(&mut self, token: &str, target: &QueryTarget) -> Result<Verification> {
        let mut ctx = self.context().await?;
        let verifier = proof(&ctx.before.installation.0, token);
        let start = query::elapsed()?;
        let tx = bounded(&mut ctx.client).await?;
        let row = tx
            .query_one(
                "SELECT public.check_recovery($1::text::public.installation,$2,$3,$4)",
                &[
                    &ctx.expected,
                    &&self.isolation[..],
                    &&verifier[..],
                    &&target.digest()[..],
                ],
            )
            .await;
        let row = match row {
            Ok(row) => {
                tx.commit().await.map_err(lost)?;
                row
            }
            Err(e) => {
                tx.rollback().await.map_err(lost)?;
                let error =
                    if e.code() == Some(&tokio_postgres::error::SqlState::INSUFFICIENT_PRIVILEGE) {
                        Error::Forbidden
                    } else {
                        Error::Authority
                    };
                return self.deny(&ctx, 17, error);
            }
        };
        let left: u64 = row
            .try_get::<_, i64>(0)
            .map_err(lost)?
            .try_into()
            .map_err(lost)?;
        self.record(
            &ctx,
            17,
            ctx.before.primary.0,
            Digest(target.digest()),
            audit::Phase::Verification,
            0,
        )?;
        let grant = Verification {
            #[cfg(target_os = "linux")]
            socket: None,
            target: target.digest(),
            current: ctx.before,
            isolation: self.isolation,
            expires: start
                .checked_add(Duration::from_micros(left))
                .ok_or(Error::Authority)?,
            changes: self.journal.changes(),
        };
        grant.check(target)?;
        Ok(grant)
    }

    /// Persist the exact response commitment before the verifier releases
    /// any result. An expired or superseded capability cannot finish a read.
    pub async fn verification_outcome(
        &mut self,
        permit: &Verification,
        target: &QueryTarget,
        status: u16,
        digest: [u8; 32],
    ) -> Result<()> {
        permit.check(target)?;
        let ctx = self.context().await?;
        if permit.authority() != ctx.before
            || permit.isolation() != self.isolation
            || digest == [0; 32]
            || !matches!(status, 200 | 403 | 404 | 410 | 429 | 503)
        {
            return self.deny(&ctx, 17, Error::Forbidden);
        }
        let resource = Digest(hash(&[
            b"rsim.recovery.outcome.v2\0",
            &target.digest(),
            &status.to_be_bytes(),
            &digest,
        ]));
        permit.check(target)?;
        self.record(
            &ctx,
            17,
            ctx.before.primary.0,
            resource,
            audit::Phase::Verification,
            status,
        )?;
        permit.check(target)
    }

    /// Close the verifier at the approved cut. The journal change cancels all
    /// outstanding grants, including one issued before the database commit.
    pub async fn retire_verifier(
        &mut self,
        permit: &Verification,
        token: &str,
        target: &QueryTarget,
        answers: [u8; 32],
    ) -> Result<[u8; 32]> {
        permit.check(target)?;
        let fresh = self.verify(token, target).await?;
        let mut ctx = self.context().await?;
        if answers == [0; 32]
            || permit.isolation() != self.isolation
            || permit.authority() != ctx.before
            || fresh.authority() != ctx.before
        {
            return self.deny(&ctx, 18, Error::Forbidden);
        }
        let actor = ctx.before.primary.0;
        let verifier = proof(&ctx.before.installation.0, token);
        let change = ctx.transition(18, actor, &[&self.isolation, &target.digest(), &answers])?;
        permit.check(target)?;
        fresh.check(target)?;
        self.record(&ctx, 18, actor, change.change, audit::Phase::Intent, 0)?;
        self.journal.prepare(change)?;
        let tx = bounded(&mut ctx.client).await?;
        tx.query_one(
            "SELECT public.retire_verifier($1::text::public.installation,$2,$3,$4,$5,$6,$7)",
            &[
                &ctx.expected,
                &&ctx.op.0[..],
                &&actor[..],
                &&self.isolation[..],
                &&verifier[..],
                &&target.digest()[..],
                &&change.change.0[..],
            ],
        )
        .await
        .map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        reconcile_identity(self.db, self.journal).await?;
        self.record(&ctx, 18, actor, change.change, audit::Phase::Completed, 0)?;
        if permit.check(target).is_ok() || fresh.check(target).is_ok() {
            return Err(Error::Authority);
        }
        match self.verify(token, target).await {
            Err(Error::Forbidden) => Ok(hash(&[
                b"rsim.recovery.retired.v2\0",
                &self.isolation,
                &target.digest(),
                &change.operation.0,
                &change.change.0,
                &change.successor.authorization.digest.0,
                &self.checkpoint().digest,
            ])),
            Err(e) => Err(e),
            Ok(_) => Err(Error::Integrity),
        }
    }

    /// The independent owner approves the permanent administrator and the
    /// local sign-in policy for this destination and recovery revision.
    pub fn binding_message(&self, name: &str, allow_local: bool) -> [u8; 32] {
        let t = self.journal.head();
        hash(&[
            b"rsim.bind-local.v2\0",
            &t.installation.0,
            &t.primary.0,
            &t.recovery_epoch.to_be_bytes(),
            &t.authorization.digest.0,
            &self.isolation,
            &[u8::from(allow_local)],
            name.as_bytes(),
        ])
    }

    pub async fn bind(
        &mut self,
        source: Source,
        credential: &str,
        name: &str,
        password: &str,
        allow_local: bool,
        signature: [u8; 64],
    ) -> Result<()> {
        let mut ctx = self.context().await?;
        let message = self.binding_message(name, allow_local);
        if !crate::valid_user_name(name)
            || crate::check_password(password).is_err()
            || verify_approval(self.owner, &message, &signature).is_err()
        {
            return self.deny(&ctx, 15, Error::Forbidden);
        }
        let proof = proof(&ctx.before.installation.0, credential);
        let attempt = ctx.attempt(15, source, name, &proof, allow_local).await?;
        if let Err(e) = attempt.valid() {
            return self.deny(&ctx, 15, e);
        }
        let actor = attempt.actor.ok_or(Error::Authority)?;
        let phc = password_hash(password).await?;
        self.commit(
            ctx,
            Local {
                code: 15,
                actor,
                name,
                password: &phc,
                proof: &proof,
                token: &message,
            },
            allow_local,
            None,
        )
        .await
    }

    /// The offline operator receives the challenge over the existing
    /// authenticated station channel. A standalone site keeps its usual prompt.
    pub async fn confirm_interactive(
        &mut self,
        source: Source,
        name: &str,
        answer: impl FnOnce(&[u8]) -> Option<Zeroizing<Vec<u8>>>,
    ) -> Result<()> {
        use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD as URL};
        #[derive(serde::Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Answer {
            password: String,
            devices: [webauthn::Registration; 2],
            signature: String,
        }
        impl Drop for Answer {
            fn drop(&mut self) {
                zeroize::Zeroize::zeroize(&mut self.password);
            }
        }
        let mut ctx = self.context().await?;
        let tx = bounded(&mut ctx.client).await?;
        let row = tx
            .query_one(
                "SELECT * FROM public.recovery_profile($1::text::public.installation,$2)",
                &[&ctx.expected, &&self.isolation[..]],
            )
            .await
            .map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        if !row.try_get::<_, bool>(0).map_err(lost)? {
            let raw = answer(&[]).ok_or(Error::Forbidden)?;
            return self
                .confirm(source, name, std::str::from_utf8(&raw).map_err(lost)?)
                .await;
        }
        let origin: &str = row.try_get(1).map_err(lost)?;
        let actor: [u8; 16] = row
            .try_get::<_, &[u8]>(2)
            .map_err(lost)?
            .try_into()
            .map_err(lost)?;
        let head = hash(&[&crate::authority::initial_record(ctx.before)]);
        let challenge = hash(&[
            b"rsim.recovery.webauthn.v1\0",
            &head,
            &ctx.op.0,
            &actor,
            &self.isolation,
            &random::<32>()?,
        ]);
        let nonces = [0u8, 1].map(|index| hash(&[&challenge, &[index]]));
        let prompt = serde_json::to_vec(
            &serde_json::json!({"origin":origin,"subject":URL.encode(actor),
            "challenge":URL.encode(challenge),"registration":nonces.map(|v|URL.encode(v))}),
        )
        .map_err(lost)?;
        let started = query::elapsed()?;
        let attempt = ctx.attempt(16, source, name, &[], false).await?;
        if attempt.actor != Some(actor) {
            return self.deny(&ctx, 16, Error::Forbidden);
        }
        let reply = answer(&prompt).ok_or(Error::Forbidden)?;
        let Ok(value) = serde_json::from_slice::<Answer>(&reply) else {
            return self.deny(&ctx, 16, Error::Forbidden);
        };
        let proof = match attempt.password(&value.password).await {
            Ok(v) => v,
            Err(e) => return self.deny(&ctx, 16, e),
        };
        let approved = (|| -> Result<_> {
            let left = value.devices[0].validate(origin, &nonces[0], &actor)?;
            let right = value.devices[1].validate(origin, &nonces[1], &actor)?;
            if left.id == right.id || left.public_key == right.public_key {
                return Err(Error::Forbidden);
            }
            let binding = |f: &webauthn::Factor| hash(&[&f.public_key, &hash(&[f.id.as_bytes()])]);
            let message = [
                b"rsim.recovery.factors.v1\0".as_slice(),
                &challenge,
                &binding(&left),
                &binding(&right),
            ]
            .concat();
            let signature = URL.decode(&value.signature).map_err(|_| Error::Forbidden)?;
            verify_approval(
                self.owner,
                &message,
                signature
                    .as_slice()
                    .try_into()
                    .map_err(|_| Error::Forbidden)?,
            )?;
            let elapsed = query::elapsed()?
                .checked_sub(started)
                .ok_or(Error::Authority)?;
            if elapsed >= Duration::from_secs(298) {
                return Err(Error::Forbidden);
            }
            Ok(serde_json::json!([left, right]))
        })();
        let devices = match approved {
            Ok(v) => v,
            Err(e) => return self.deny(&ctx, 16, e),
        };
        let digest = hash(&[&challenge, &serde_json::to_vec(&devices).map_err(lost)?]);
        self.commit(
            ctx,
            Local {
                code: 16,
                actor,
                name,
                password: "",
                proof: &proof,
                token: &digest,
            },
            false,
            Some(devices),
        )
        .await
    }

    /// Perform the same password and rate checks as normal local sign-in
    /// while listeners and normal session issuance remain closed.
    pub async fn confirm(&mut self, source: Source, name: &str, password: &str) -> Result<()> {
        let mut ctx = self.context().await?;
        let attempt = ctx.attempt(16, source, name, &[], false).await?;
        let proof = match attempt.password(password).await {
            Ok(v) => v,
            Err(e) => return self.deny(&ctx, 16, e),
        };
        let actor = attempt.actor.ok_or(Error::Authority)?;
        self.commit(
            ctx,
            Local {
                code: 16,
                actor,
                name,
                password: "",
                proof: &proof,
                token: &[],
            },
            false,
            None,
        )
        .await
    }

    async fn commit(
        &mut self,
        mut ctx: Context,
        change: Local<'_>,
        allow_local: bool,
        factors: Option<serde_json::Value>,
    ) -> Result<()> {
        let Local {
            code,
            actor,
            name,
            password,
            proof,
            token,
        } = change;
        let transition = ctx.transition(
            code,
            actor,
            &[
                &self.isolation,
                name.as_bytes(),
                password.as_bytes(),
                proof,
                token,
            ],
        )?;
        self.record(
            &ctx,
            code,
            actor,
            transition.change,
            audit::Phase::Intent,
            0,
        )?;
        // Validate the factor set before preparing a permanent binding. The
        // final transaction checks the same inputs again under the row lock.
        for preview in [true, false] {
            if !preview {
                self.journal.prepare(transition)?;
            }
            let tx = bounded(&mut ctx.client).await?;
            if let Some(keys) = &factors {
                tx.query_one(
                    "SELECT public.recover_factors($1::text::public.installation,$2,$3,$4)",
                    &[&ctx.expected, &&self.isolation[..], &&actor[..], keys],
                )
                .await
                .map_err(lost)?;
            }
            tx.query_one("SELECT public.recover_local($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11)",
                &[&ctx.expected,&&ctx.op.0[..],&&actor[..],&i32::from(code),&&self.isolation[..],
                    &name,&password,&proof,&&self.owner[..],&allow_local,&&transition.change.0[..]]).await.map_err(lost)?;
            if preview {
                tx.rollback().await.map_err(lost)?;
            } else {
                tx.commit().await.map_err(lost)?;
            }
        }
        reconcile_identity(self.db, self.journal).await?;
        self.record(
            &ctx,
            code,
            actor,
            transition.change,
            audit::Phase::Completed,
            0,
        )?;
        Ok(())
    }
}

impl Recovery<'_, '_> {
    /// Count quarantined work only after the importer and reset agree.
    pub async fn inventory(&self, operation: [u8; 16]) -> Result<[u64; 4]> {
        let ctx = self.context().await?;
        let epoch = i64::try_from(ctx.before.recovery_epoch).map_err(lost)?;
        let row = ctx
            .client
            .query_one(
                "SELECT * FROM public.restored_inventory($1,$2,$3)",
                &[&&ctx.before.installation.0[..], &epoch, &&operation[..]],
            )
            .await
            .map_err(lost)?;
        let mut counts = [0; 4];
        for (i, n) in counts.iter_mut().enumerate() {
            *n = row
                .try_get::<_, i64>(i)
                .map_err(lost)?
                .try_into()
                .map_err(lost)?;
        }
        Ok(counts)
    }

    pub fn activation_message(
        &self,
        operation: [u8; 16],
        proof: [u8; 32],
        has_snapshot: bool,
        expires: u64,
    ) -> Result<[u8; 32]> {
        if self.audit.config().namespace != audit::Namespace::Recovery(self.isolation)
            || operation == [0; 16]
            || proof == [0; 32]
            || self.audit.pending().next().is_some()
            || now()? / 1_000_000 >= expires
        {
            return Err(Error::Forbidden);
        }
        Ok(hash(&[
            b"rsim.replacement.v2\0",
            &crate::authority::initial_record(self.journal.head()),
            &self.isolation,
            &operation,
            &proof,
            &self.checkpoint().digest,
            &[u8::from(has_snapshot)],
            &expires.to_be_bytes(),
        ]))
    }

    /// The recovery namespace becomes terminal. Starting the designated
    /// writer still requires a separate live journal and fresh service grants.
    pub async fn activate(
        &mut self,
        operation: [u8; 16],
        proof: [u8; 32],
        has_snapshot: bool,
        expires: u64,
        signature: [u8; 64],
    ) -> Result<AuthorityTuple> {
        let mut ctx = self.context().await?;
        let message = self.activation_message(operation, proof, has_snapshot, expires)?;
        verify_approval(self.owner, &message, &signature)?;
        let actor = ctx.before.primary.0;
        let mut change = ctx.transition(20, actor, &[&message, &signature])?;
        change.kind = ChangeKind::ActivateReplacement;
        change.successor.state = if has_snapshot {
            State::Serving
        } else {
            State::Empty
        };
        let deadline = i64::try_from(expires).map_err(lost)?;
        self.record(&ctx, 20, actor, change.change, audit::Phase::Intent, 0)?;
        self.journal.prepare_replacement(change)?;
        let tx = bounded(&mut ctx.client).await?;
        tx.query_one(
            "SELECT public.activate_replacement($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8)",
            &[&ctx.expected,&&ctx.op.0[..],&&operation[..],&&self.isolation[..],&&self.owner[..],
                &&change.change.0[..],&has_snapshot,&deadline],
        ).await.map_err(lost)?;
        tx.commit().await.map_err(lost)?;
        reconcile_identity(self.db, self.journal).await?;
        self.record(&ctx, 20, actor, change.change, audit::Phase::Completed, 0)?;
        Ok(self.journal.head())
    }
}

impl Recovery<'_, '_> {
    pub async fn confirm_emergency_denied(
        &mut self,
        source: Source,
        credential: &str,
        name: &str,
    ) -> Result<()> {
        let mut ctx = self.context().await?;
        let proof = proof(&ctx.before.installation.0, credential);
        let attempt = ctx.attempt(15, source, name, &proof, true).await?;
        if !matches!(attempt.valid(), Err(Error::MissingIdentity)) {
            return Err(Error::Integrity);
        }
        self.record(
            &ctx,
            15,
            [0; 16],
            Digest(random()?),
            audit::Phase::Denial,
            401,
        )
    }
}
