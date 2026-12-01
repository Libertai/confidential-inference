//! Fixtures, shared with the Python and JS tests: `raw-report.bin` is a bare
//! report captured with SNP_GET_REPORT inside an `aleph.exec/1` V-PROGRAM on a
//! Genoa CRN, and `raw-report-vcek.der` the VCEK AMD's KDS issued for its chip
//! and TCB. They do not come from `scripts/refresh_fixtures.py`.

use confidential_inference_core::{
    chain, check_raw_tcb, raw, raw_report_facts, raw_vcek_url, verify_raw_report, VerifyError,
};

const REPORT: &[u8] = include_bytes!("fixtures/raw-report.bin");
const VCEK: &[u8] = include_bytes!("fixtures/raw-report-vcek.der");
/// The VCEK of another chip: genuine AMD, wrong signer.
const OTHER_VCEK: &[u8] = include_bytes!("fixtures/vcek.der");

/// EPYC-Genoa `launch` register the V-PROGRAM message published.
const PUBLISHED_LAUNCH: &str = "67d5425b5ea14473bbe32cbcb4a96bce38914a2582dfc8ce9ebf3e927760b1d78b8db6096d3c47109c3d8f8acadfc73e";
/// REPORT_DATA the guest requested.
const REQUESTED_REPORT_DATA: &str = "1a0f62792e68bb0734ff86eb03b0072ece869b8c4bf051d7cced89e027d13f854259384ffae36b62c6f85fa61ab2c5b76166703a7370696b653a763130303030";

#[test]
fn amd_endorses_the_bare_report() {
    let facts = verify_raw_report(REPORT, VCEK).expect("ARK -> ASK -> VCEK -> report");
    assert_eq!(facts.version, 3);
    assert_eq!(facts.product, chain::Product::Genoa);
    assert_eq!(facts.measurement, PUBLISHED_LAUNCH);
    assert_eq!(facts.report_data, REQUESTED_REPORT_DATA);
    assert_eq!(facts.vmpl, 0);
    assert_eq!(facts.policy, 0x30000);
    assert!(!facts.debug_allowed);
    assert_eq!(facts.reported_tcb.snp, 23);
}

#[test]
fn unverified_facts_match_verified_ones() {
    assert_eq!(
        raw_report_facts(REPORT).unwrap(),
        verify_raw_report(REPORT, VCEK).unwrap()
    );
}

#[test]
fn the_vcek_url_is_the_one_that_verifies() {
    assert_eq!(
        raw_vcek_url(REPORT).unwrap(),
        "https://kdsintf.amd.com/vcek/v1/Genoa/\
         791b6afa511a21c987c7a8f99a4906689d6743984ea49fe6cc182cfb710031e8\
         e8d9c192f936907cb9a899155415bcb48ea26e04b5441c2b0ce65ee1f9d0d3de\
         ?blSPL=8&teeSPL=0&snpSPL=23&ucodeSPL=21"
    );
}

#[test]
fn a_flipped_bit_breaks_the_amd_signature() {
    for offset in [0x50, 0x90] {
        let mut forged = REPORT.to_vec();
        forged[offset] ^= 1;
        assert!(
            matches!(verify_raw_report(&forged, VCEK), Err(VerifyError::Chain(_))),
            "offset {offset:#x}"
        );
    }
}

#[test]
fn another_chips_vcek_is_refused() {
    assert!(matches!(
        verify_raw_report(REPORT, OTHER_VCEK),
        Err(VerifyError::Chain(_))
    ));
}

#[test]
fn anything_but_one_report_is_refused() {
    let mut long = REPORT.to_vec();
    long.push(0);
    for bytes in [&REPORT[..raw::REPORT_LEN - 1], &long[..], &[][..]] {
        assert_eq!(
            verify_raw_report(bytes, VCEK),
            Err(VerifyError::ReportLength { len: bytes.len() })
        );
        assert!(raw_report_facts(bytes).is_err());
        assert!(raw_vcek_url(bytes).is_err());
    }
}

#[test]
fn an_unknown_version_is_refused() {
    for version in [0u32, 1, 6] {
        let mut r = REPORT.to_vec();
        r[..4].copy_from_slice(&version.to_le_bytes());
        assert_eq!(
            verify_raw_report(&r, VCEK),
            Err(VerifyError::UnsupportedReportVersion { version })
        );
    }
}

#[test]
fn a_debuggable_guest_is_refused() {
    // POLICY.DEBUG is bit 19 of the u64 at 0x08. Editing it also breaks the
    // signature, which verify_raw_report checks first, so the policy check is
    // exercised on its own here.
    let mut r = REPORT.to_vec();
    r[0x08 + 2] |= 1 << 3;
    let facts = raw_report_facts(&r).unwrap();
    assert!(facts.debug_allowed);
    assert_eq!(facts.policy, 0x30000 | 1 << 19);
    let parsed = raw::parse_raw_report(&r).unwrap();
    assert_eq!(chain::check_policy(&parsed), Err(VerifyError::DebugAllowed));
    assert!(matches!(
        verify_raw_report(&r, VCEK),
        Err(VerifyError::Chain(_))
    ));
}

#[test]
fn a_firmware_floor_above_the_platform_is_refused() {
    let current = chain::TcbFloor {
        bootloader: 8,
        tee: 0,
        snp: 23,
        microcode: 21,
        fmc: None,
    };
    check_raw_tcb(REPORT, current).expect("the host meets its own TCB");
    // Genoa has no FMC component, so an FMC floor does not apply.
    check_raw_tcb(
        REPORT,
        chain::TcbFloor {
            fmc: Some(u8::MAX),
            ..current
        },
    )
    .expect("FMC floor is ignored without an FMC");
    assert!(matches!(
        check_raw_tcb(REPORT, chain::TcbFloor { snp: 24, ..current }),
        Err(VerifyError::TcbTooOld { .. })
    ));
}

#[test]
fn the_issued_vcek_is_bound_to_the_report() {
    let r = raw::parse_raw_report(REPORT).unwrap();
    chain::check_vcek_binding(&r, VCEK).expect("the issued VCEK matches");
}

#[test]
fn a_vcek_for_another_chip_id_is_refused() {
    let mut r = raw::parse_raw_report(REPORT).unwrap();
    r.chip_id[63] ^= 1;
    match chain::check_vcek_binding(&r, VCEK) {
        Err(VerifyError::Chain(e)) => assert!(e.contains("chip"), "{e}"),
        other => panic!("expected a chip mismatch, got {other:?}"),
    }
}

#[test]
fn a_claimed_tcb_the_vcek_was_not_issued_for_is_refused() {
    let mut r = raw::parse_raw_report(REPORT).unwrap();
    r.reported_tcb.snp += 1;
    assert!(matches!(
        chain::check_vcek_binding(&r, VCEK),
        Err(VerifyError::Chain(_))
    ));
}

#[test]
fn a_flipped_policy_or_reported_tcb_breaks_the_amd_signature() {
    // POLICY.ABI_MINOR at 0x08 and REPORTED_TCB.BOOT_LOADER at 0x180.
    for offset in [0x08, 0x180] {
        let mut forged = REPORT.to_vec();
        forged[offset] ^= 1;
        assert!(
            matches!(verify_raw_report(&forged, VCEK), Err(VerifyError::Chain(_))),
            "offset {offset:#x}"
        );
    }
}

#[test]
fn non_zero_reserved_bytes_are_refused() {
    // Reserved bytes 2..6 of CURRENT_TCB, REPORTED_TCB, COMMITTED_TCB and
    // LAUNCH_TCB on Genoa, and the reserved word before REPORT_DATA.
    for offset in [0x38 + 2, 0x180 + 5, 0x1E0 + 3, 0x1F0 + 4, 0x4C] {
        let mut r = REPORT.to_vec();
        r[offset] = 1;
        assert!(
            matches!(raw_report_facts(&r), Err(VerifyError::MalformedReport(_))),
            "offset {offset:#x}"
        );
        assert!(matches!(
            verify_raw_report(&r, VCEK),
            Err(VerifyError::MalformedReport(_))
        ));
    }
}
