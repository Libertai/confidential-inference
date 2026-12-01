"""Raw-report fixtures live once, in core/tests/fixtures (see
core/tests/raw_report.rs for how they were captured). Nothing here reaches AMD."""

import pathlib

import pytest

from libertai_confidential import (
    AttestationError,
    TcbFloor,
    raw_report_facts,
    raw_vcek_url,
    verify_raw_report,
)
from libertai_confidential import verify as verify_module

CORE_FIXTURES = pathlib.Path(__file__).resolve().parents[2] / "core" / "tests" / "fixtures"
REPORT = (CORE_FIXTURES / "raw-report.bin").read_bytes()
VCEK = (CORE_FIXTURES / "raw-report-vcek.der").read_bytes()
OTHER_VCEK = (pathlib.Path(__file__).parent / "fixtures" / "vcek.der").read_bytes()
#: EPYC-Genoa `launch` register the V-PROGRAM message published.
LAUNCH = "67d5425b5ea14473bbe32cbcb4a96bce38914a2582dfc8ce9ebf3e927760b1d78b8db6096d3c47109c3d8f8acadfc73e"
#: REPORT_DATA the guest requested.
REPORT_DATA = "1a0f62792e68bb0734ff86eb03b0072ece869b8c4bf051d7cced89e027d13f854259384ffae36b62c6f85fa61ab2c5b76166703a7370696b653a763130303030"


@pytest.fixture(autouse=True)
def offline_kds(monkeypatch):
    monkeypatch.setattr(verify_module, "_load_vcek", lambda url, client: VCEK)


def test_amd_endorses_the_bare_report():
    facts = verify_raw_report(REPORT)
    assert facts["product"] == "Genoa"
    assert facts["version"] == 3
    assert facts["measurement"] == LAUNCH
    assert facts["report_data"] == REPORT_DATA
    assert facts["vmpl"] == 0
    assert facts["policy"] == 0x30000
    assert facts["debug_allowed"] is False
    assert facts["reported_tcb"] == {"bootloader": 8, "tee": 0, "snp": 23, "microcode": 21, "fmc": None}


def test_unverified_facts_match_verified_ones():
    assert raw_report_facts(REPORT) == verify_raw_report(REPORT, vcek=VCEK)


def test_the_vcek_url_names_the_chip():
    assert raw_vcek_url(REPORT).startswith("https://kdsintf.amd.com/vcek/v1/Genoa/791b6afa")


def test_a_flipped_bit_loses_amds_signature():
    forged = bytearray(REPORT)
    forged[0x90] ^= 1
    with pytest.raises(AttestationError, match="AMD does not endorse"):
        verify_raw_report(bytes(forged))


def test_another_chips_vcek_is_refused():
    with pytest.raises(AttestationError, match="AMD does not endorse"):
        verify_raw_report(REPORT, vcek=OTHER_VCEK)


@pytest.mark.parametrize("report", [REPORT[:-1], REPORT + b"\0", b""])
def test_anything_but_one_report_is_refused(report):
    with pytest.raises(AttestationError, match="expected 1184"):
        verify_raw_report(report, vcek=VCEK)


def test_a_platform_below_the_firmware_floor_is_refused():
    floor = TcbFloor(bootloader=8, tee=0, snp=24, microcode=21)
    with pytest.raises(AttestationError, match="firmware is"):
        verify_raw_report(REPORT, tcb_floor=floor)
