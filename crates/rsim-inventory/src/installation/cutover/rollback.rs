//! Rollback assessments are advisory. A signed assessment never changes the
//! database, grants a lease, reuses an issuer secret or starts a service.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecoveryPath {
    IsolatedPreCutover,
    ReconcileNewWrites,
    RestoreWithLossRecord,
    RemainOffline,
}

/// Nothing in this decision function opens a service or destroys a source.
/// Unknown write status is handled as a write.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rollback {
    pub fence: Id,
    pub original: Id,
    pub compatible: bool,
    pub trust: Id,
    pub audit: Id,
    pub writes: Option<bool>,
    pub changed_issuers: BTreeSet<Id>,
    pub current: BTreeMap<Id, Id>,
    pub reconciliation: Option<Id>,
    pub eligible_set: Option<Id>,
    pub loss: Option<Id>,
}
impl Rollback {
    pub fn path(&self) -> RecoveryPath {
        let valid = |id: Id| id.0 != [0; 32];
        if !self.compatible
            || self.changed_issuers.len() != self.current.len()
            || ![self.fence, self.original, self.trust, self.audit]
                .into_iter()
                .all(valid)
            || self.changed_issuers.iter().any(|k| {
                self.current
                    .get(k)
                    .is_none_or(|v| !valid(*k) || !valid(*v) || self.changed_issuers.contains(v))
            })
        {
            return RecoveryPath::RemainOffline;
        }
        if self.writes == Some(false) {
            if self.reconciliation.is_some() || self.eligible_set.is_some() || self.loss.is_some() {
                return RecoveryPath::RemainOffline;
            }
            return RecoveryPath::IsolatedPreCutover;
        }
        if self.reconciliation.is_some_and(valid)
            && self.eligible_set.is_none()
            && self.loss.is_none()
        {
            return RecoveryPath::ReconcileNewWrites;
        }
        if self.reconciliation.is_none()
            && self.eligible_set.is_some_and(valid)
            && self.eligible_set != Some(self.original)
            && self.loss.is_some_and(valid)
        {
            return RecoveryPath::RestoreWithLossRecord;
        }
        RecoveryPath::RemainOffline
    }
}

impl RecoveryPath {
    pub fn code(self) -> &'static str {
        match self {
            Self::IsolatedPreCutover => "isolated-pre-cutover",
            Self::ReconcileNewWrites => "reconcile-new-writes",
            Self::RestoreWithLossRecord => "restore-with-loss-record",
            Self::RemainOffline => "remain-offline",
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Assessment {
    pub order: Order,
    pub evidence: Rollback,
}

impl Assessment {
    pub fn message(&self, moment: u64) -> Result<Vec<u8>> {
        let order = &self.order;
        order.check(moment)?;
        if order.step != Step::Hold
            || order.checks["fence"] != self.evidence.fence
            || order.checks["rollback_disposition"].0
                != sha256(&serde_json::to_vec(&self.evidence).map_err(lost)?)
        {
            return Err(Error::Forbidden);
        }
        Ok([b"rsim.cutover.assess.v1\0".as_slice(), &order.message()?].concat())
    }
    fn verified_path(&self, recorded: bool) -> RecoveryPath {
        if recorded && self.evidence.writes == Some(false) {
            return RecoveryPath::RemainOffline;
        }
        self.evidence.path()
    }
}

pub async fn assess(
    db: &Db,
    journal: &mut Journal,
    assessment: &Assessment,
    sig: &[u8],
) -> Result<RecoveryPath> {
    let order = &assessment.order;
    let body = assessment.message(now()?)?;
    UnparsedPublicKey::new(&ED25519, order.owner.0)
        .verify(&body, sig)
        .map_err(|_| Error::Forbidden)?;
    let mut ctx = Context::fresh(db, journal, Namespace::Live).await?;
    if !order.matches(ctx.before) || journal.pending().is_some() || journal.next_denial().is_some()
    {
        return Err(Error::Forbidden);
    }
    let tx = bounded(&mut ctx.client).await?;
    let row = tx
        .query_one(
            "SELECT public.assess_conversion($1::text::public.installation,$2,$3,$4)",
            &[
                &ctx.expected,
                &&order.owner.0[..],
                &&order.package.0[..],
                &(order.expires as i64),
            ],
        )
        .await
        .map_err(lost)?;
    let recorded: bool = row.try_get(0).map_err(lost)?;
    tx.commit().await.map_err(lost)?;
    Ok(assessment.verified_path(recorded))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn id(n: u8) -> Id {
        Id([n; 32])
    }
    #[test]
    fn failed_conversion_never_restores_a_rotated_issuer_or_ignores_new_writes() {
        let mut a = Assessment {
            order: Order {
                version: 1,
                site: [1; 16],
                primary: [2; 16],
                writer: [3; 16],
                operation: [4; 16],
                epoch: 1,
                writer_epoch: 1,
                authorization: id(13),
                publication: id(14),
                package: id(15),
                owner: id(16),
                step: Step::Hold,
                checks: BTreeMap::from([
                    ("fence".into(), id(1)),
                    ("loss_review".into(), id(12)),
                    ("rollback_disposition".into(), id(17)),
                ]),
                issued: 800,
                expires: 900,
            },
            evidence: Rollback {
                fence: id(1),
                original: id(2),
                compatible: true,
                trust: id(3),
                audit: id(4),
                writes: Some(false),
                changed_issuers: BTreeSet::from([id(5)]),
                current: BTreeMap::new(),
                reconciliation: None,
                eligible_set: None,
                loss: None,
            },
        };
        use RecoveryPath::*;
        assert_eq!(a.verified_path(false), RemainOffline);
        a.evidence.current.insert(id(5), id(5));
        assert_eq!(a.verified_path(false), RemainOffline);
        a.evidence.current.insert(id(5), id(6));
        assert_eq!(a.verified_path(false), IsolatedPreCutover);
        assert_eq!(a.verified_path(true), RemainOffline);
        assert!(a.message(850).is_err());
        a.order.checks.insert(
            "rollback_disposition".into(),
            Id(sha256(&serde_json::to_vec(&a.evidence).unwrap())),
        );
        assert!(a.message(850).is_ok());
        assert!(a.message(900).is_err());
        a.evidence.writes = None;
        assert!(a.message(850).is_err());
        assert_eq!(a.verified_path(false), RemainOffline);
        a.evidence.writes = Some(true);
        a.evidence.reconciliation = Some(id(7));
        assert_eq!(a.verified_path(true), ReconcileNewWrites);
        a.evidence.reconciliation = None;
        a.evidence.eligible_set = Some(id(8));
        assert_eq!(a.verified_path(true), RemainOffline);
        a.evidence.loss = Some(id(9));
        assert_eq!(a.verified_path(true), RestoreWithLossRecord);
        a.evidence.compatible = false;
        assert_eq!(a.verified_path(true), RemainOffline);
    }
}
