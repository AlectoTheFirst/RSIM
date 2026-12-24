//! Independent control socket for standalone pilot administration. An
//! approval signs the exact input and head. A password is never part of
//! that record and is verified in a separate rate-limited local exchange.
use super::*;
use rsim_store::codec::cbor::Decoder;
use serde::Deserialize;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    owner: [u8; 32],
    second: [u8; 32],
    approver: [u8; 16],
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Request {
    head: [u8; 32],
    account: String,
    subject: [u8; 16],
    operation: [u8; 16],
    issued: i64,
    expires: i64,
    action: Action,
}
#[derive(Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum Action {
    Grant {
        service: String,
        instance: [u8; 16],
        purpose: i32,
        key: [u8; 32],
        version: i64,
    },
    Collect {
        job: [u8; 16],
        target: [u8; 32],
        idempotency: [u8; 32],
    },
    Trust {
        job: [u8; 16],
        target: [u8; 32],
        idempotency: [u8; 32],
        approver: [u8; 16],
    },
}

impl Approvals {
    pub async fn apply(&self, db: &Db, journal: &mut Journal, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut input = Decoder::new(bytes).map_err(lost)?;
        input.record(74, 6).map_err(lost)?;
        let payload = input.bytes(8192).map_err(lost)?;
        let signature = input.fixed().map_err(lost)?;
        let second = input.bytes(64).map_err(lost)?;
        let password = std::str::from_utf8(input.bytes(4096).map_err(lost)?).map_err(lost)?;
        input.finish().map_err(lost)?;
        let message = [b"rsim.pilot.approval.v1\0".as_slice(), payload].concat();
        if self.owner == [0; 32] {
            return Err(Error::Forbidden);
        }
        verify_approval(self.owner, &message, &signature)?;
        let request: Request = serde_json::from_slice(payload).map_err(|_| Error::Forbidden)?;
        let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
        let actor = request.subject;
        if request.head != hash(&[&crate::authority::initial_record(ctx.before)])
            || !matches!(ctx.before.state, State::Empty | State::Serving)
            || actor == [0; 16]
            || request.operation == [0; 16]
            || !crate::valid_user_name(&request.account)
        {
            return Err(Error::Forbidden);
        }
        let mut holder = None;
        let mut service = None;
        let mut root = None;
        let mut key_version = None;
        let mut job_id = None;
        let mut target_hash = None;
        let mut idem = None;
        let mut co = None;
        let purpose = match &request.action {
            Action::Grant {
                service: login,
                instance,
                purpose,
                key,
                version,
            } => {
                if *instance == [0; 16]
                    || *key == [0; 32]
                    || !matches!(
                        login.as_str(),
                        "rsim_api"
                            | "rsim_collector"
                            | "rsim_rotation"
                            | "rsim_backup"
                            | "rsim_audit"
                    )
                {
                    return Err(Error::Forbidden);
                }
                service = Some(login.as_str());
                holder = Some(instance.as_slice());
                root = Some(key.as_slice());
                key_version = Some(*version);
                *purpose
            }
            Action::Collect {
                job,
                target,
                idempotency,
            }
            | Action::Trust {
                job,
                target,
                idempotency,
                ..
            } => {
                if *job == [0; 16] || *target == [0; 32] || *idempotency == [0; 32] {
                    return Err(Error::Forbidden);
                }
                job_id = Some(job.as_slice());
                target_hash = Some(target.as_slice());
                idem = Some(idempotency.as_slice());
                if let Action::Trust { approver, .. } = &request.action {
                    if *approver != self.approver
                        || *approver == actor
                        || *approver == [0; 16]
                        || [self.owner, [0; 32]].contains(&self.second)
                    {
                        return Err(Error::Forbidden);
                    }
                    verify_approval(self.second, &message, second.try_into().map_err(lost)?)?;
                    co = Some(approver.as_slice());
                    12
                } else {
                    10
                }
            }
        };
        if co.is_none() && !second.is_empty() {
            return Err(Error::Forbidden);
        }
        ctx.op = OperationId(request.operation);
        let source = Source(hash(&[b"rsim.pilot.owner.v1\0", &self.owner]));
        let attempt = ctx
            .attempt(11, source, &request.account, &[], false)
            .await?;
        let proof = match attempt.password(password).await {
            Ok(p) if attempt.actor == Some(actor) => p,
            result => {
                let err = result.err().unwrap_or(Error::Forbidden);
                ctx.deny(19, err).await?;
                return Err(Error::Forbidden);
            }
        };
        let transition = ctx.transition(19, actor, &[payload, &signature, second])?;
        const SQL: &str =
            "SELECT public.approve_pilot($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10,
            $11,$12,$13,$14,$15,$16,$17,$18,$19,$20)";
        for preview in [true, false] {
            if !preview {
                ctx.decision(19, actor, transition.change, None).await?;
                journal.prepare(transition)?;
            }
            let tx = bounded(&mut ctx.client).await?;
            let result = tx
                .query_one(
                    SQL,
                    &[
                        &ctx.expected,
                        &&ctx.op.0[..],
                        &&actor[..],
                        &request.account,
                        &&proof[..],
                        &&self.owner[..],
                        &request.issued,
                        &request.expires,
                        &&transition.change.0[..],
                        &&ctx.outcome[..],
                        &service,
                        &holder,
                        &root,
                        &key_version,
                        &purpose,
                        &job_id,
                        &target_hash,
                        &idem,
                        &co,
                        &preview,
                    ],
                )
                .await;
            if preview {
                tx.rollback().await.map_err(lost)?;
                if !result.is_err_and(|e| e.code().is_some_and(|c| c.code() == "P3801")) {
                    ctx.deny(19, Error::Forbidden).await?;
                    return Err(Error::Forbidden);
                }
            } else {
                result.map_err(lost)?;
                tx.commit().await.map_err(lost)?;
            }
        }
        reconcile_identity(db, journal).await?;
        Ok(crate::authority::initial_record(journal.head()))
    }
}
