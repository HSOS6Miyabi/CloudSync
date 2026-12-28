// Test-only retirement contract. Observations are supplied facts, not OS authority.
// Nothing here opens a root, registers, reverts, hydrates, or writes durable storage.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Scope {
    root_id: u128,
    state_id: u128,
    owner_epoch: u128,
    registration: u128,
    publication_census: [u8; 32],
    data_census: [u8; 32],
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Phase { Registered, ArmedRevert, PlainVerified, UnregisterAttempted, Retired }
// UnregisterAttempted is a durable pre-call arm, not proof that native code ran.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum RetirementBasis { IssuedAndObservedAbsent, ReconciledAbsenceOnly }
#[derive(Clone, Debug, PartialEq, Eq)]
struct Durable {
    scope: Scope,
    phase: Phase,
    token: Option<u128>,
    retirement_basis: Option<RetirementBasis>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Registration { ExactCurrent, DefinitelyAbsent, UnknownOrDrifted }
struct Observation<'a> {
    scope: &'a Scope,
    registration: Registration,
    all_resident: bool,
    plain_tree: bool,
}
#[derive(Debug, PartialEq, Eq)]
enum Refusal { Drift, WrongPhase, Unqualified, NoClaim }
type Result<T> = std::result::Result<T, Refusal>;

// A claim exists only in the process that successfully arms the exact old row.
// Reopening a durable record never reconstructs this value.
struct Claim {
    scope: Scope,
    token: u128,
    revert_issued: bool,
    unregister_issued: bool,
}
impl Durable {
    fn exact(&self, o: &Observation<'_>) -> Result<()> {
        if &self.scope != o.scope { return Err(Refusal::Drift); }
        if !o.all_resident { return Err(Refusal::Unqualified); }
        Ok(())
    }
    // Model the atomic compare-and-commit of an already verified plan. A real
    // owner must durably commit it before ever acting with the returned claim.
    fn arm(&mut self, old: &Durable, o: &Observation<'_>, token: u128) -> Result<Claim> {
        if self != old { return Err(Refusal::Drift); }
        self.exact(o)?;
        if self.phase != Phase::Registered || self.token.is_some() || self.retirement_basis.is_some() { return Err(Refusal::WrongPhase); }
        if token == 0 || o.registration != Registration::ExactCurrent { return Err(Refusal::Unqualified); }
        self.phase = Phase::ArmedRevert;
        self.token = Some(token);
        Ok(Claim { scope: self.scope.clone(), token, revert_issued: false, unregister_issued: false })
    }
    fn require_claim(&self, claim: &Claim, phase: Phase) -> Result<()> {
        if self.phase != phase { return Err(Refusal::WrongPhase); }
        if self.scope != claim.scope || self.token != Some(claim.token) { return Err(Refusal::NoClaim); }
        Ok(())
    }
    fn issue_revert(&self, claim: &mut Claim, o: &Observation<'_>) -> Result<()> {
        self.require_claim(claim, Phase::ArmedRevert)?;
        self.exact(o)?;
        if o.registration != Registration::ExactCurrent { return Err(Refusal::Unqualified); }
        if claim.revert_issued { return Err(Refusal::NoClaim); }
        claim.revert_issued = true;
        Ok(())
    }
    fn record_plain(&mut self, claim: &Claim, o: &Observation<'_>) -> Result<()> {
        self.require_claim(claim, Phase::ArmedRevert)?;
        self.exact(o)?;
        if !claim.revert_issued || !o.plain_tree || o.registration != Registration::ExactCurrent {
            return Err(Refusal::Unqualified);
        }
        self.phase = Phase::PlainVerified;
        Ok(())
    }
    fn arm_unregister(&mut self, claim: &Claim, o: &Observation<'_>) -> Result<()> {
        self.require_claim(claim, Phase::PlainVerified)?;
        self.exact(o)?;
        if !o.plain_tree || o.registration != Registration::ExactCurrent { return Err(Refusal::Unqualified); }
        self.phase = Phase::UnregisterAttempted;
        Ok(())
    }
    fn issue_unregister(&self, claim: &mut Claim, o: &Observation<'_>) -> Result<()> {
        self.require_claim(claim, Phase::UnregisterAttempted)?;
        self.exact(o)?;
        if !o.plain_tree || o.registration != Registration::ExactCurrent { return Err(Refusal::Unqualified); }
        if claim.unregister_issued { return Err(Refusal::NoClaim); }
        claim.unregister_issued = true;
        Ok(())
    }
    // Normal live finalization requires the unique claim to have issued the
    // native call. This still proves only issued + independently absent, not
    // a successful native return or that this call caused absence.
    fn settle_live(&mut self, claim: &Claim, reviewed: &Durable, o: &Observation<'_>) -> Result<()> {
        self.require_claim(claim, Phase::UnregisterAttempted)?;
        if !claim.unregister_issued { return Err(Refusal::NoClaim); }
        self.settle_observed(reviewed,o,RetirementBasis::IssuedAndObservedAbsent)
    }
    // After losing the volatile claim, explicit independently reviewed absence
    // can settle the local retirement only. Never claim that native ran/replay.
    fn reconcile_absent(&mut self, reviewed: &Durable, o: &Observation<'_>) -> Result<()> {
        self.settle_observed(reviewed,o,RetirementBasis::ReconciledAbsenceOnly)
    }
    fn settle_observed(&mut self, reviewed: &Durable, o: &Observation<'_>, basis: RetirementBasis) -> Result<()> {
        if self != reviewed { return Err(Refusal::Drift); }
        self.exact(o)?;
        if self.phase != Phase::UnregisterAttempted || self.token.is_none() || self.retirement_basis.is_some() { return Err(Refusal::WrongPhase); }
        if o.registration != Registration::DefinitelyAbsent || !o.plain_tree { return Err(Refusal::Unqualified); }
        self.phase = Phase::Retired;
        self.retirement_basis = Some(basis);
        Ok(())
    }
    fn reopen(&self, o: &Observation<'_>) -> Result<Reopen> {
        self.exact(o)?;
        Ok(match (self.phase, self.token, self.retirement_basis, o.registration, o.plain_tree) {
            (Phase::Registered, None, None, Registration::ExactCurrent, _) => Reopen::Registered,
            (Phase::Retired, Some(_), Some(_), Registration::DefinitelyAbsent, true) => Reopen::RetiredReadOnly,
            _ => Reopen::HoldReadOnly,
        })
    }
}
#[derive(Debug, PartialEq, Eq)]
enum Reopen { Registered, RetiredReadOnly, HoldReadOnly }
#[cfg(test)]
mod tests {
    use super::*;
    fn initial() -> Durable {
        Durable { scope: Scope { root_id: 1, state_id: 2, owner_epoch: 3, registration: 4,
            publication_census: [5; 32], data_census: [6; 32] }, phase: Phase::Registered, token: None, retirement_basis: None }
    }
    fn obs(scope: &Scope, registration: Registration, plain_tree: bool) -> Observation<'_> {
        Observation { scope, registration, all_resident: true, plain_tree }
    }
    #[test]
    fn v3_retirement_arm_precedes_actions_and_exact_absence_settlement() {
        let mut row = initial(); let old = row.clone(); let scope = old.scope.clone();
        let current = obs(&scope, Registration::ExactCurrent, false);
        let plain = obs(&scope, Registration::ExactCurrent, true);
        let absent = obs(&scope, Registration::DefinitelyAbsent, true);
        assert_eq!(row.reopen(&current), Ok(Reopen::Registered));
        let mut claim = row.arm(&old, &current, 7).unwrap();
        assert_eq!(row.phase, Phase::ArmedRevert);
        assert_eq!(row.issue_unregister(&mut claim, &plain), Err(Refusal::WrongPhase));
        assert!(row.arm(&old, &current, 8).is_err());
        row.issue_revert(&mut claim, &current).unwrap();
        assert!(row.issue_revert(&mut claim, &current).is_err());
        assert!(row.record_plain(&claim, &current).is_err());
        row.record_plain(&claim, &plain).unwrap();
        row.arm_unregister(&claim, &plain).unwrap();
        assert_eq!(row.phase, Phase::UnregisterAttempted);
        let armed = row.clone();
        assert_eq!(row.settle_live(&claim,&armed,&absent),Err(Refusal::NoClaim));
        assert_eq!(row,armed);
        row.issue_unregister(&mut claim, &plain).unwrap();
        assert!(row.issue_unregister(&mut claim, &plain).is_err());
        let reviewed = row.clone();
        assert!(row.reconcile_absent(&reviewed, &plain).is_err());
        row.settle_live(&claim,&reviewed,&absent).unwrap();
        assert_eq!(row.retirement_basis,Some(RetirementBasis::IssuedAndObservedAbsent));
        assert_eq!(row.reopen(&absent), Ok(Reopen::RetiredReadOnly));
        assert!(row.reconcile_absent(&reviewed, &absent).is_err());
        assert_eq!(row.scope, old.scope);
    }
    #[test]
    fn v3_retirement_reopen_interrupted_never_rearms_or_recovers_claim() {
        let mut row = initial(); let old = row.clone(); let scope = old.scope.clone();
        let current = obs(&scope, Registration::ExactCurrent, false);
        let plain = obs(&scope, Registration::ExactCurrent, true);
        let absent = obs(&scope, Registration::DefinitelyAbsent, true);
        let mut claim = row.arm(&old, &current, 7).unwrap();
        let mut reopened = row.clone();
        assert_eq!(reopened.reopen(&current), Ok(Reopen::HoldReadOnly));
        let old_armed = reopened.clone();
        assert!(reopened.arm(&old_armed, &current, 8).is_err());
        assert!(reopened.reconcile_absent(&old_armed, &absent).is_err());
        row.issue_revert(&mut claim, &current).unwrap();
        row.record_plain(&claim, &plain).unwrap();
        let mut reopened = row.clone();
        assert_eq!(reopened.reopen(&plain), Ok(Reopen::HoldReadOnly));
        let old_plain = reopened.clone();
        assert!(reopened.arm(&old_plain, &plain, 8).is_err());
        assert!(reopened.reconcile_absent(&old_plain, &absent).is_err());
        row.arm_unregister(&claim, &plain).unwrap();
        row.issue_unregister(&mut claim, &plain).unwrap();
        drop(claim); // the only in-process action claim is lost
        let reviewed = row.clone();
        assert_eq!(row.reopen(&plain), Ok(Reopen::HoldReadOnly));
        assert_eq!(row.reopen(&absent), Ok(Reopen::HoldReadOnly)); // no implicit settlement
        assert!(row.arm(&reviewed, &plain, 8).is_err());
        assert!(row.reconcile_absent(&reviewed, &plain).is_err());
        row.reconcile_absent(&reviewed, &absent).unwrap();
        assert_eq!(row.retirement_basis,Some(RetirementBasis::ReconciledAbsenceOnly));
        assert_eq!(row.reopen(&absent), Ok(Reopen::RetiredReadOnly));
        // The durable arm alone may precede a crash before native invocation.
        // Independently observed absence permits only the reconciliation basis.
        let mut pre_call = reviewed.clone();
        pre_call.reconcile_absent(&reviewed,&absent).unwrap();
        assert_eq!(pre_call.retirement_basis,Some(RetirementBasis::ReconciledAbsenceOnly));
    }
    #[test]
    fn v3_retirement_scope_and_inventory_drift_hold_without_row_change() {
        let mut row = initial(); let old = row.clone(); let scope = old.scope.clone();
        let current = obs(&scope, Registration::ExactCurrent, false);
        let plain = obs(&scope, Registration::ExactCurrent, true);
        let mut claim = row.arm(&old, &current, 7).unwrap();
        let armed = row.clone();
        let mut drift = scope.clone(); drift.data_census[0] ^= 1;
        assert_eq!(row.issue_revert(&mut claim, &obs(&drift, Registration::ExactCurrent, false)), Err(Refusal::Drift));
        let offline = Observation { all_resident: false, ..obs(&scope, Registration::ExactCurrent, false) };
        assert_eq!(row.issue_revert(&mut claim, &offline), Err(Refusal::Unqualified));
        assert_eq!(row, armed);
        row.issue_revert(&mut claim, &current).unwrap();
        row.record_plain(&claim, &plain).unwrap();
        row.arm_unregister(&claim, &plain).unwrap();
        let pending = row.clone();
        for changed in [Scope { root_id: 9, ..scope.clone() }, Scope { state_id: 9, ..scope.clone() },
            Scope { owner_epoch: 9, ..scope.clone() }, Scope { registration: 9, ..scope.clone() },
            Scope { publication_census: [9;32], ..scope.clone() }, drift] {
            assert_eq!(row.reconcile_absent(&pending, &obs(&changed, Registration::DefinitelyAbsent, true)), Err(Refusal::Drift));
        }
        assert!(row.reconcile_absent(&pending, &obs(&scope, Registration::UnknownOrDrifted, true)).is_err());
        assert!(row.reconcile_absent(&pending, &obs(&scope, Registration::DefinitelyAbsent, false)).is_err());
        assert_eq!(row, pending);
    }
}

#[path = "explorer_joint_v3_retirement_sqlite.rs"]
mod sqlite;
