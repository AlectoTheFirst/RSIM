//! Independent control socket for standalone pilot administration. An
//! approval signs the exact input and head. A password is never part of
//! that record and is verified in a separate rate-limited local exchange.
use super::*;
use rsim_store::codec::cbor::Decoder;
use serde::Deserialize;

#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Approvals {
    owner: [u8; 32],
    second: [u8; 32],
    reviewer: Option<[u8; 32]>,
    custody: Option<Custody>,
    approver: [u8; 16],
}
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Custody {
    recipient: [u8; 16],
    public: [u8; 32],
    key: [u8; 32],
    version: u64,
    archive: [u8; 32],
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
    Approver {
        name: String,
        approver: [u8; 16],
    },
    Register {
        instance: [u8; 16],
        key: [u8; 32],
        version: i64,
        purpose: i32,
        escrow: [u8; 32],
        fingerprint: [u8; 32],
        ciphertext: Vec<u8>,
        receipt: Vec<u8>,
    },
    Transfer {
        transfer: [u8; 16],
        approver: [u8; 16],
        target: [u8; 32],
        decision: [u8; 16],
        outcome: [u8; 16],
    },
    Review {
        decision: Review,
        sequence: i64,
        marker: [u8; 32],
        envelope: [u8; 32],
        receipt: [u8; 32],
        evidence: [u8; 32],
        drill: Option<[u8; 16]>,
        witness: Vec<u8>,
    },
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

#[derive(Deserialize)]
#[serde(rename_all = "snake_case")]
enum Review {
    IntegrityChecked,
    RestoreVerified,
    Quarantined,
}

struct Control<'a> {
    kind: &'static str,
    name: &'a str,
    number: i64,
    purpose: i32,
    fields: Vec<&'a [u8]>,
}

impl Approvals {
    /// The installed access channel uses the same pinned roles as a local
    /// review. A retired or unregistered signing subject cannot cosign.
    pub(super) async fn review_keys(
        &self,
        ctx: &Context,
        owner: [u8; 32],
        actor: [u8; 16],
    ) -> Result<[[u8; 32]; 2]> {
        let reviewer = self.reviewer.ok_or(Error::Forbidden)?;
        if owner != self.owner
            || [owner, [0; 32]].contains(&self.second)
            || [owner, self.second, [0; 32]].contains(&reviewer)
            || [actor, [0; 16], ctx.before.writer.0].contains(&self.approver)
        {
            return Err(Error::Forbidden);
        }
        let active: bool = ctx
            .client
            .query_one(
                "SELECT public.pilot_signer($1::text::public.installation,$2,$3)",
                &[&ctx.expected, &&self.approver[..], &&self.second[..]],
            )
            .await
            .map_err(lost)?
            .try_get(0)
            .map_err(lost)?;
        if !active {
            return Err(Error::Forbidden);
        }
        Ok([self.second, reviewer])
    }
    pub async fn apply(&self, db: &Db, journal: &mut Journal, bytes: &[u8]) -> Result<Vec<u8>> {
        let mut input = Decoder::new(bytes).map_err(|_| Error::Forbidden)?;
        input.record(74, 6).map_err(|_| Error::Forbidden)?;
        let payload = input.bytes(8192).map_err(|_| Error::Forbidden)?;
        let signature = input.fixed().map_err(|_| Error::Forbidden)?;
        let second = input.bytes(64).map_err(|_| Error::Forbidden)?;
        let password = std::str::from_utf8(input.bytes(4096).map_err(|_| Error::Forbidden)?)
            .map_err(|_| Error::Forbidden)?;
        input.finish().map_err(|_| Error::Forbidden)?;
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
        let mut extended = None;
        let mut holder = None;
        let mut service = None;
        let mut root = None;
        let mut key_version = None;
        let mut job_id = None;
        let mut target_hash = None;
        let mut idem = None;
        let mut co = None;
        let purpose = match &request.action {
            Action::Approver { name, approver } => {
                if self.approver != *approver
                    || !crate::valid_user_name(name)
                    || name == &request.account
                {
                    return Err(Error::Forbidden);
                }
                extended = Some(Control {
                    kind: "approver",
                    name,
                    number: 0,
                    purpose: 0,
                    fields: vec![approver, &self.second],
                });
                0
            }
            Action::Register {
                instance,
                key,
                version,
                purpose,
                escrow,
                fingerprint,
                ciphertext,
                receipt,
            } => {
                use crate::custody::{Escrow, KeyRef, Pin, Purpose, Recipient};
                let custody = self.custody.as_ref().ok_or(Error::Forbidden)?;
                let installation = ctx.before.installation;
                let usage = match purpose {
                    1 => Purpose::Store,
                    2 => Purpose::RegistryBootstrap,
                    3 => Purpose::IndexBootstrap,
                    4 => Purpose::ContentNaming,
                    5 => Purpose::Device,
                    9 => Purpose::Audit,
                    10 => Purpose::Backup,
                    13 => Purpose::PublicationSignature,
                    14 => Purpose::RegistrySignature,
                    15 => Purpose::SetSignature,
                    _ => return Err(Error::Forbidden),
                };
                if [self.owner, self.second, [0; 32]].contains(&custody.archive)
                    || *fingerprint == [0; 32]
                    || *version <= 0
                    || ciphertext.is_empty()
                    || hash(&[receipt]) != *escrow
                {
                    return Err(Error::Forbidden);
                }
                let record = Escrow {
                    pin: Pin {
                        key: KeyRef {
                            installation,
                            purpose: usage,
                            recipient: InstanceId(*instance),
                            id: *key,
                            version: *version as u64,
                        },
                        fingerprint: Digest(*fingerprint),
                    },
                    recipient: Recipient::new(
                        KeyRef {
                            installation,
                            purpose: Purpose::Recovery,
                            recipient: InstanceId(custody.recipient),
                            id: custody.key,
                            version: custody.version,
                        },
                        custody.public,
                    )
                    .map_err(lost)?,
                    ciphertext: ciphertext.clone(),
                };
                verify_approval(
                    custody.archive,
                    &record.receipt_message(),
                    receipt
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Forbidden)?,
                )?;
                extended = Some(Control {
                    kind: "register",
                    name: "",
                    number: *version,
                    purpose: *purpose,
                    fields: vec![instance, key, escrow],
                });
                0
            }
            Action::Transfer {
                transfer,
                approver,
                target,
                decision,
                outcome,
            } => {
                if *approver != self.approver
                    || *decision == *outcome
                    || transfer == &request.operation
                {
                    return Err(Error::Forbidden);
                }
                extended = Some(Control {
                    kind: "transfer",
                    name: "",
                    number: 0,
                    purpose: 0,
                    fields: vec![transfer, approver, target, decision, outcome],
                });
                0
            }
            Action::Review {
                decision,
                sequence,
                marker,
                envelope,
                receipt,
                evidence,
                drill,
                witness,
            } => {
                let key = self.reviewer.ok_or(Error::Forbidden)?;
                let action = match decision {
                    Review::IntegrityChecked => "integrity_checked",
                    Review::RestoreVerified => "restore_verified",
                    Review::Quarantined => "quarantined",
                };
                if [self.second, self.owner, [0; 32]].contains(&key)
                    || matches!(decision, Review::RestoreVerified) != drill.is_some()
                    || drill == &Some([0; 16])
                {
                    return Err(Error::Forbidden);
                }
                let data = hash(&[
                    b"rsim.backup.review.v2\0",
                    &ctx.before.installation.0,
                    &request.operation,
                    &request.head,
                    &sequence.to_be_bytes(),
                    marker,
                    envelope,
                    receipt,
                    evidence,
                    &drill.unwrap_or_default(),
                    &request.issued.to_be_bytes(),
                    &request.expires.to_be_bytes(),
                    action.as_bytes(),
                ]);
                verify_approval(
                    key,
                    &data,
                    witness
                        .as_slice()
                        .try_into()
                        .map_err(|_| Error::Forbidden)?,
                )?;
                let mut fields: Vec<&[u8]> = vec![marker, envelope, receipt, evidence];
                if let Some(id) = drill {
                    fields.push(id);
                }
                extended = Some(Control {
                    kind: action,
                    name: "",
                    number: *sequence,
                    purpose: 0,
                    fields,
                });
                0
            }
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
                    verify_approval(
                        self.second,
                        &message,
                        second.try_into().map_err(|_| Error::Forbidden)?,
                    )?;
                    co = Some(approver.as_slice());
                    12
                } else {
                    10
                }
            }
        };
        if let Some(control) = &extended {
            if [self.owner, [0; 32]].contains(&self.second)
                || [actor, [0; 16], ctx.before.writer.0].contains(&self.approver)
                || control
                    .fields
                    .iter()
                    .any(|bytes| bytes.iter().all(|b| *b == 0))
            {
                return Err(Error::Forbidden);
            }
            verify_approval(
                self.second,
                &message,
                second.try_into().map_err(|_| Error::Forbidden)?,
            )?;
        } else if co.is_none() && !second.is_empty() {
            return Err(Error::Forbidden);
        }
        if !second.is_empty() && !matches!(&request.action, Action::Approver { .. }) {
            let active: bool = ctx
                .client
                .query_one(
                    "SELECT public.pilot_signer($1::text::public.installation,$2,$3)",
                    &[&ctx.expected, &&self.approver[..], &&self.second[..]],
                )
                .await
                .map_err(lost)?
                .try_get(0)
                .map_err(lost)?;
            if !active {
                return Err(Error::Forbidden);
            }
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
            let result = if let Some(x) = &extended {
                tx.query_one(
                    "SELECT public.pilot_control($1::text::public.installation,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16)",
                    &[&ctx.expected, &&ctx.op.0[..], &&actor[..], &request.account, &&proof[..], &&self.owner[..],
                        &request.issued, &request.expires, &&transition.change.0[..], &&ctx.outcome[..],
                        &x.kind,&x.name,&x.number,&x.purpose,&x.fields,&preview]
                ).await
            } else {
                tx.query_one(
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
                .await
            };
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
