//! JavaScript bindings. The verification itself lives in the core crate: this
//! layer only converts types and turns errors into exceptions, so a browser
//! and a Node client run byte-for-byte the same checks.

use confidential_inference_core as core;
use serde::Serialize;
use wasm_bindgen::prelude::*;

/// What a report says about the peer, for display and debugging. Reading these
/// is not verifying them: use `verify`.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ReportFacts {
    pub product: String,
    pub measurement: String,
    pub chip_id: String,
    pub report_data: String,
    pub debug_allowed: bool,
    pub smt_allowed: bool,
    pub reported_tcb: Tcb,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Tcb {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fmc: Option<u8>,
}

impl From<core::Tcb> for Tcb {
    fn from(t: core::Tcb) -> Self {
        Self {
            bootloader: t.bootloader,
            tee: t.tee,
            snp: t.snp,
            microcode: t.microcode,
            fmc: t.fmc,
        }
    }
}

/// What a bare report states. Only trustworthy when `verifyRawReport` returned
/// it.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct RawReportFacts {
    pub version: u32,
    pub product: String,
    pub measurement: String,
    pub report_data: String,
    pub host_data: String,
    pub vmpl: u32,
    /// The 64-bit policy as a hex string: a JS number cannot hold every u64.
    pub policy: String,
    pub debug_allowed: bool,
    pub smt_allowed: bool,
    pub chip_id: String,
    pub reported_tcb: Tcb,
    pub launch_tcb: Tcb,
}

impl From<core::ReportFacts> for RawReportFacts {
    fn from(f: core::ReportFacts) -> Self {
        Self {
            version: f.version,
            product: f.product.as_str().to_string(),
            measurement: f.measurement,
            report_data: f.report_data,
            host_data: f.host_data,
            vmpl: f.vmpl,
            policy: format!("{:#x}", f.policy),
            debug_allowed: f.debug_allowed,
            smt_allowed: f.smt_allowed,
            chip_id: f.chip_id,
            reported_tcb: f.reported_tcb.into(),
            launch_tcb: f.launch_tcb.into(),
        }
    }
}

fn raw_facts_value(f: core::ReportFacts) -> Result<JsValue, JsError> {
    serde_wasm_bindgen::to_value(&RawReportFacts::from(f)).map_err(|e| JsError::new(&e.to_string()))
}

fn js_err(e: core::VerifyError) -> JsError {
    JsError::new(&e.to_string())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The AMD Key Distribution Service URL of the VCEK that signed this peer's
/// report. The caller fetches it; the answer only changes when the host's
/// firmware does, so it is worth caching.
#[wasm_bindgen(js_name = vcekUrl)]
pub fn vcek_url(cert_der: &[u8]) -> Result<String, JsError> {
    core::vcek_url(cert_der).map_err(js_err)
}

/// Full verification. Returns the launch measurement that matched, or throws.
///
/// `expected` are the measurements the deployment published, one per vCPU type.
#[wasm_bindgen]
pub fn verify(cert_der: &[u8], vcek_der: &[u8], expected: Vec<String>) -> Result<String, JsError> {
    core::verify(cert_der, vcek_der, &expected).map_err(js_err)
}

/// Reject a platform whose firmware is older than the caller requires. Separate
/// from `verify` because the floor is policy: it has to be raised whenever AMD
/// publishes an SEV firmware advisory.
#[wasm_bindgen(js_name = checkTcb)]
pub fn check_tcb(
    cert_der: &[u8],
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
    fmc: Option<u8>,
) -> Result<(), JsError> {
    let att = core::attestation_from_cert(cert_der).map_err(js_err)?;
    let report = core::chain::parse_report(&att.data).map_err(js_err)?;
    core::chain::check_tcb(
        &report,
        core::chain::TcbFloor {
            bootloader,
            tee,
            snp,
            microcode,
            fmc,
        },
    )
    .map_err(js_err)
}

/// Decode the report without judging it.
#[wasm_bindgen(js_name = reportFacts)]
pub fn report_facts(cert_der: &[u8]) -> Result<JsValue, JsError> {
    let att = core::attestation_from_cert(cert_der).map_err(js_err)?;
    let r = core::chain::parse_report(&att.data).map_err(js_err)?;
    let facts = ReportFacts {
        product: core::chain::product(&r)
            .map_err(js_err)?
            .as_str()
            .to_string(),
        measurement: hex(&r.measurement),
        chip_id: hex(&r.chip_id),
        report_data: hex(&r.report_data),
        debug_allowed: r.policy.debug_allowed(),
        smt_allowed: r.policy.smt_allowed(),
        reported_tcb: Tcb {
            bootloader: r.reported_tcb.bootloader,
            tee: r.reported_tcb.tee,
            snp: r.reported_tcb.snp,
            microcode: r.reported_tcb.microcode,
            fmc: r.reported_tcb.fmc,
        },
    };
    serde_wasm_bindgen::to_value(&facts).map_err(|e| JsError::new(&e.to_string()))
}

/// Verify a bare 1184-byte SNP report: AMD signed it and the guest is not
/// debuggable. Returns its facts, or throws. Comparing `measurement` and
/// `reportData` against what they should be is the caller's job.
#[wasm_bindgen(js_name = verifyRawReport)]
pub fn verify_raw_report(report: &[u8], vcek_der: &[u8]) -> Result<JsValue, JsError> {
    raw_facts_value(core::verify_raw_report(report, vcek_der).map_err(js_err)?)
}

/// Decode a bare report WITHOUT verifying it: nothing here is trustworthy until
/// `verifyRawReport` accepts the same bytes.
#[wasm_bindgen(js_name = rawReportFacts)]
pub fn raw_report_facts(report: &[u8]) -> Result<JsValue, JsError> {
    raw_facts_value(core::raw_report_facts(report).map_err(js_err)?)
}

/// The AMD Key Distribution Service URL of the VCEK that signed a bare report.
#[wasm_bindgen(js_name = rawVcekUrl)]
pub fn raw_vcek_url(report: &[u8]) -> Result<String, JsError> {
    core::raw_vcek_url(report).map_err(js_err)
}

/// Reject a bare report from a platform whose firmware is older than the
/// caller requires.
#[wasm_bindgen(js_name = checkRawTcb)]
pub fn check_raw_tcb(
    report: &[u8],
    bootloader: u8,
    tee: u8,
    snp: u8,
    microcode: u8,
    fmc: Option<u8>,
) -> Result<(), JsError> {
    core::check_raw_tcb(
        report,
        core::chain::TcbFloor {
            bootloader,
            tee,
            snp,
            microcode,
            fmc,
        },
    )
    .map_err(js_err)
}

/// Establish that an Aleph message is the one `sender` published, and return
/// its verified content as JSON text. Fetching the message is the caller's job;
/// where it came from does not matter, because the hash and the signature
/// settle what it is.
#[wasm_bindgen(js_name = verifyAlephMessage)]
pub fn verify_aleph_message(message_json: &str, sender: Option<String>) -> Result<String, JsError> {
    core::aleph::verify_message(message_json, sender.as_deref()).map_err(js_err)
}
