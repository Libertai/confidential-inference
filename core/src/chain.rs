//! AMD signature chain: ARK → ASK → VCEK → report.
//!
//! Without this, everything else in the crate only proves that *someone*
//! produced a well-formed blob. The ARK and ASK are compiled in (AMD's
//! published roots), so a client trusts AMD, not the KDS it talks to; only the
//! per-chip VCEK is fetched, and it is self-authenticating against the ASK.
//!
//! Fetching is the caller's job: this crate stays network-free so it runs
//! unchanged in a browser, where the fetch belongs to the host anyway.

use sev::certs::snp::{builtin, ca, Certificate, Chain, Verifiable};
use sev::firmware::guest::AttestationReport;
use sev::parser::{ByteParser, Decoder};

use crate::VerifyError;

/// EPYC generation, which selects both the AMD roots and the KDS path.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Product {
    Milan,
    Genoa,
    Turin,
}

impl Product {
    /// The name AMD uses in KDS paths and in its certificate subjects.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Milan => "Milan",
            Self::Genoa => "Genoa",
            Self::Turin => "Turin",
        }
    }

    fn roots(self) -> Result<ca::Chain, VerifyError> {
        let (ark, ask) = match self {
            Self::Milan => (builtin::milan::ark(), builtin::milan::ask()),
            Self::Genoa => (builtin::genoa::ark(), builtin::genoa::ask()),
            Self::Turin => (builtin::turin::ark(), builtin::turin::ask()),
        };
        Ok(ca::Chain {
            ark: ark.map_err(|e| VerifyError::Chain(e.to_string()))?,
            ask: ask.map_err(|e| VerifyError::Chain(e.to_string()))?,
        })
    }
}

/// Size of a firmware attestation report, every version.
pub const REPORT_LEN: usize = 1184;

/// The report signature covers bytes 0..0x2A0.
const SIGNED_LEN: usize = 0x2A0;

/// Decode the 1184-byte firmware report.
///
/// The signature is checked over the decoded report re-encoded, which zeroes
/// reserved bytes, so a report whose signed bytes do not round-trip is refused:
/// otherwise the bytes a caller reads would not be the bytes AMD signed.
pub fn parse_report(report: &[u8]) -> Result<AttestationReport, VerifyError> {
    if report.len() < REPORT_LEN {
        return Err(VerifyError::ShortReport { len: report.len() });
    }
    let mut cursor = std::io::Cursor::new(report);
    let parsed = AttestationReport::decode(&mut cursor, ())
        .map_err(|e| VerifyError::MalformedReport(e.to_string()))?;
    let encoded = parsed
        .to_bytes()
        .map_err(|e| VerifyError::MalformedReport(e.to_string()))?;
    if encoded[..SIGNED_LEN] != report[..SIGNED_LEN] {
        return Err(VerifyError::MalformedReport(
            "reserved bytes are not zero".into(),
        ));
    }
    Ok(parsed)
}

/// Which EPYC signed this report. Version 3 reports carry CPUID directly;
/// version 2 ones predate those fields, and the only generation that can reach
/// us there is the one whose roots verify, so this reports Genoa and lets the
/// signature check be the arbiter.
pub fn product(report: &AttestationReport) -> Result<Product, VerifyError> {
    match (report.cpuid_fam_id, report.cpuid_mod_id) {
        (Some(0x19), Some(model)) => match model {
            0x00..=0x0F => Ok(Product::Milan),
            0x10..=0x1F | 0xA0..=0xAF => Ok(Product::Genoa),
            _ => Err(VerifyError::UnknownProduct {
                family: 0x19,
                model,
            }),
        },
        (Some(0x1A), Some(0x00..=0x11)) => Ok(Product::Turin),
        (Some(family), Some(model)) => Err(VerifyError::UnknownProduct { family, model }),
        _ => Ok(Product::Genoa),
    }
}

/// URL of the VCEK that signed this report, at AMD's Key Distribution Service.
/// The VCEK is per-chip *and* per-TCB, so it changes whenever the host's
/// firmware is updated; callers should key any cache on the whole URL.
pub fn vcek_url(report: &AttestationReport) -> Result<String, VerifyError> {
    let product = product(report)?;
    let tcb = &report.reported_tcb;
    let chip: String = report.chip_id.iter().map(|b| format!("{b:02x}")).collect();
    let mut url = format!(
        "https://kdsintf.amd.com/vcek/v1/{}/{chip}?blSPL={}&teeSPL={}&snpSPL={}&ucodeSPL={}",
        product.as_str(),
        tcb.bootloader,
        tcb.tee,
        tcb.snp,
        tcb.microcode,
    );
    // Turin and later derive the VCEK from an FMC version too; omitting it
    // returns a certificate that does not verify the report.
    if let Some(fmc) = tcb.fmc {
        url.push_str(&format!("&fmcSPL={fmc}"));
    }
    Ok(url)
}

/// AMD endorses this report: ARK self-signs, signs the ASK, which signs the
/// caller-supplied VCEK, which signs the report body, and the VCEK is the one
/// AMD issued for the chip and TCB the report claims.
pub fn verify_report(report: &AttestationReport, vcek_der: &[u8]) -> Result<(), VerifyError> {
    check_vcek_binding(report, vcek_der)?;
    let vek = Certificate::from_der(vcek_der).map_err(|e| VerifyError::Chain(e.to_string()))?;
    let chain = Chain {
        ca: product(report)?.roots()?,
        vek,
    };
    (&chain, report)
        .verify()
        .map_err(|e| VerifyError::Chain(e.to_string()))
}

/// VCEK extension OIDs (AMD "Versioned Chip Endorsement Key Certificate"
/// spec): one SPL per TCB component, and the chip's hardware ID.
const OID_BL_SPL: &str = "1.3.6.1.4.1.3704.1.3.1";
const OID_TEE_SPL: &str = "1.3.6.1.4.1.3704.1.3.2";
const OID_SNP_SPL: &str = "1.3.6.1.4.1.3704.1.3.3";
const OID_UCODE_SPL: &str = "1.3.6.1.4.1.3704.1.3.8";
const OID_FMC_SPL: &str = "1.3.6.1.4.1.3704.1.3.9";
const OID_HWID: &str = "1.3.6.1.4.1.3704.1.4";

/// The VCEK was issued for the chip and the TCB the report claims.
///
/// A VCEK key signs whatever report bytes it is given, so the signature alone
/// does not stop the holder of an old-TCB VCEK key from claiming a newer TCB or
/// another chip. Every SPL must equal the matching `reported_tcb` component and
/// hwID must equal `chip_id`; a missing extension fails.
pub fn check_vcek_binding(report: &AttestationReport, vcek_der: &[u8]) -> Result<(), VerifyError> {
    let mismatch = |what: &str| VerifyError::Chain(format!("VCEK was not issued for this {what}"));
    let (_, cert) = x509_parser::parse_x509_certificate(vcek_der)
        .map_err(|e| VerifyError::Chain(format!("VCEK does not parse: {e}")))?;
    let ext = |oid: &str| -> Result<&[u8], VerifyError> {
        cert.extensions()
            .iter()
            .find(|e| e.oid.to_id_string() == oid)
            .map(|e| e.value)
            .ok_or_else(|| VerifyError::Chain(format!("VCEK lacks extension {oid}")))
    };
    let spl = |oid: &str| -> Result<u8, VerifyError> {
        let (rest, int) = x509_parser::der_parser::der::parse_der_integer(ext(oid)?)
            .map_err(|_| VerifyError::Chain(format!("VCEK extension {oid} is not an integer")))?;
        let value = int
            .as_u32()
            .ok()
            .filter(|_| rest.is_empty())
            .and_then(|v| u8::try_from(v).ok())
            .ok_or_else(|| VerifyError::Chain(format!("VCEK extension {oid} is out of range")))?;
        Ok(value)
    };

    let tcb = &report.reported_tcb;
    if spl(OID_BL_SPL)? != tcb.bootloader
        || spl(OID_TEE_SPL)? != tcb.tee
        || spl(OID_SNP_SPL)? != tcb.snp
        || spl(OID_UCODE_SPL)? != tcb.microcode
    {
        return Err(mismatch("TCB"));
    }

    // Turin and later derive the VCEK from an FMC SPL too, and identify the
    // chip by 8 bytes; CHIP_ID carries them followed by zeros.
    let hwid_len = match product(report)? {
        Product::Milan | Product::Genoa => 64,
        Product::Turin => {
            let fmc = tcb.fmc.ok_or_else(|| mismatch("TCB"))?;
            if spl(OID_FMC_SPL)? != fmc {
                return Err(mismatch("TCB"));
            }
            8
        }
    };
    let raw = ext(OID_HWID)?;
    // hwID is the bare bytes in AMD's certificates; accept a DER OCTET STRING
    // wrapping of the same length too.
    let hwid = match raw.len() {
        n if n == hwid_len => raw,
        n if n == hwid_len + 2 && raw[0] == 0x04 && usize::from(raw[1]) == hwid_len => &raw[2..],
        _ => return Err(mismatch("chip")),
    };
    let (chip, rest) = report.chip_id.split_at(hwid_len);
    if hwid != chip || rest.iter().any(|b| *b != 0) {
        return Err(mismatch("chip"));
    }
    Ok(())
}

/// The guest must not be debuggable: with DEBUG_ALLOWED the host can read and
/// write guest memory, which makes every other check decorative.
pub fn check_policy(report: &AttestationReport) -> Result<(), VerifyError> {
    if report.policy.debug_allowed() {
        return Err(VerifyError::DebugAllowed);
    }
    Ok(())
}

/// Minimum acceptable platform firmware, compared component-wise against the
/// TCB the VCEK was derived from.
///
/// A chip running firmware with a known escape gets a perfectly valid VCEK, so
/// the signature chain alone does not answer "is this platform patched". The
/// floor is policy, not a fact about the report: it is the caller's, and it has
/// to be raised whenever AMD publishes an SEV firmware advisory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcbFloor {
    pub bootloader: u8,
    pub tee: u8,
    pub snp: u8,
    pub microcode: u8,
    /// FMC firmware, which only Turin and later have: ignored for reports
    /// without an FMC component.
    pub fmc: Option<u8>,
}

/// The platform is at or above the caller's firmware floor.
pub fn check_tcb(report: &AttestationReport, floor: TcbFloor) -> Result<(), VerifyError> {
    let tcb = &report.reported_tcb;
    let below = |name: &str, got: u8, want: u8| VerifyError::TcbTooOld {
        component: name.to_string(),
        got,
        want,
    };
    if tcb.bootloader < floor.bootloader {
        return Err(below("bootloader", tcb.bootloader, floor.bootloader));
    }
    if tcb.tee < floor.tee {
        return Err(below("tee", tcb.tee, floor.tee));
    }
    if tcb.snp < floor.snp {
        return Err(below("snp", tcb.snp, floor.snp));
    }
    if tcb.microcode < floor.microcode {
        return Err(below("microcode", tcb.microcode, floor.microcode));
    }
    if let (Some(got), Some(want)) = (tcb.fmc, floor.fmc) {
        if got < want {
            return Err(below("fmc", got, want));
        }
    }
    Ok(())
}
