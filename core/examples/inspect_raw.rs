//! Prints what a bare SEV-SNP report states, unverified, and the KDS URL of the
//! VCEK needed to verify it:
//!
//!   cargo run -p confidential-inference-core --example inspect_raw -- report.bin

use confidential_inference_core::{raw_report_facts, raw_vcek_url};

fn main() {
    let path = std::env::args()
        .nth(1)
        .expect("usage: inspect_raw <report.bin>");
    let report = std::fs::read(&path).expect("report unreadable");
    println!(
        "{:#?}",
        raw_report_facts(&report).expect("malformed report")
    );
    println!("vcek {}", raw_vcek_url(&report).unwrap());
}
