//! Bare SEV-SNP reports: the 1184 bytes SNP_GET_REPORT returns, with no
//! certificate around them.
//!
//! The guest chooses REPORT_DATA itself, so there is no TLS key to bind here:
//! what REPORT_DATA has to commit to, and which measurement is acceptable, are
//! the caller's to check against the facts this returns.

use sev::firmware::guest::AttestationReport;

use crate::chain::{self, Product};
use crate::VerifyError;

pub use crate::chain::REPORT_LEN;

/// Report versions this crate can parse and AMD's roots can verify.
const SUPPORTED_VERSIONS: core::ops::RangeInclusive<u32> = 2..=5;

/// Offset of POLICY: a little-endian u64.
const POLICY_OFFSET: usize = 0x08;

/// A TCB as the report encodes it. `fmc` is only present on Turin and later.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
    pub fmc: Option<u8>,
}

impl From<&sev::firmware::host::TcbVersion> for Tcb {
    fn from(t: &sev::firmware::host::TcbVersion) -> Self {
        Self {
            bootloader: t.bootloader,
            tee: t.tee,
            snp: t.snp,
            microcode: t.microcode,
            fmc: t.fmc,
        }
    }
}

/// What a report states. Hex fields are lowercase, as V-PROGRAM messages encode
/// them. Only trustworthy when returned by [`verify_raw_report`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportFacts {
    pub version: u32,
    pub product: Product,
    pub measurement: String,
    pub report_data: String,
    pub host_data: String,
    pub vmpl: u32,
    /// Raw guest policy, as the 64-bit field in the report.
    pub policy: u64,
    pub debug_allowed: bool,
    pub smt_allowed: bool,
    pub chip_id: String,
    /// TCB the VCEK was derived from; what a firmware floor compares against.
    pub reported_tcb: Tcb,
    /// Platform TCB when the guest launched.
    pub launch_tcb: Tcb,
}

/// Decode a bare report, refusing anything that is not exactly one report of a
/// version this crate understands, with zero reserved bytes.
/// `chain::parse_report` alone would accept trailing bytes.
pub fn parse_raw_report(report: &[u8]) -> Result<AttestationReport, VerifyError> {
    if report.len() != REPORT_LEN {
        return Err(VerifyError::ReportLength { len: report.len() });
    }
    let version = u32::from_le_bytes(report[..4].try_into().expect("4 bytes"));
    if !SUPPORTED_VERSIONS.contains(&version) {
        return Err(VerifyError::UnsupportedReportVersion { version });
    }
    chain::parse_report(report)
}

fn facts(raw: &[u8], r: &AttestationReport) -> Result<ReportFacts, VerifyError> {
    let policy = u64::from_le_bytes(
        raw[POLICY_OFFSET..POLICY_OFFSET + 8]
            .try_into()
            .expect("8 bytes"),
    );
    Ok(ReportFacts {
        version: r.version,
        product: chain::product(r)?,
        measurement: hex::encode(r.measurement),
        report_data: hex::encode(r.report_data),
        host_data: hex::encode(r.host_data),
        vmpl: r.vmpl,
        policy,
        debug_allowed: r.policy.debug_allowed(),
        smt_allowed: r.policy.smt_allowed(),
        chip_id: hex::encode(r.chip_id),
        reported_tcb: (&r.reported_tcb).into(),
        launch_tcb: (&r.launch_tcb).into(),
    })
}

/// UNVERIFIED: decode a bare report without checking who signed it. Anyone can
/// produce bytes that parse; use [`verify_raw_report`] before trusting any field.
pub fn raw_report_facts(report: &[u8]) -> Result<ReportFacts, VerifyError> {
    facts(report, &parse_raw_report(report)?)
}

/// AMD endorses this bare report and the guest is not debuggable. Returns what
/// the report states.
///
/// Verified here: exactly one report of version 2 to 5 with zero reserved
/// bytes, ARK → ASK → VCEK → report, a VCEK issued for the report's chip and
/// `reported_tcb`, and a policy without DEBUG. `vcek_der` comes from
/// [`raw_vcek_url`]; fetching and caching it is the caller's.
///
/// A valid signature only says that *some* SEV-SNP guest produced the bytes.
/// Still the caller's:
/// - `measurement` is one the V-PROGRAM message publishes
///   (`verification.measurements[].registers.launch`, any `vcpu_type`), read
///   from a message whose hash was checked, not from the party being verified;
/// - `report_data` commits to what the guest was meant to bind (a key, an
///   address, a nonce): the guest fills it freely, so without this a genuine
///   report can be replayed by anyone who saw it;
/// - `reported_tcb` meets a firmware floor ([`check_raw_tcb`]), raised with
///   each AMD SEV firmware advisory;
/// - `vmpl == 0` when the report must come from the guest kernel rather than a
///   less privileged level under an SVSM.
pub fn verify_raw_report(report: &[u8], vcek_der: &[u8]) -> Result<ReportFacts, VerifyError> {
    let r = parse_raw_report(report)?;
    chain::verify_report(&r, vcek_der)?;
    chain::check_policy(&r)?;
    facts(report, &r)
}

/// The AMD KDS URL of the VCEK that signed this bare report.
pub fn raw_vcek_url(report: &[u8]) -> Result<String, VerifyError> {
    chain::vcek_url(&parse_raw_report(report)?)
}

/// The platform that produced this bare report is at or above `floor`.
pub fn check_raw_tcb(report: &[u8], floor: chain::TcbFloor) -> Result<(), VerifyError> {
    chain::check_tcb(&parse_raw_report(report)?, floor)
}
