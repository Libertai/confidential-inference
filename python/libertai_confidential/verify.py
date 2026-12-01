"""Verification, plus the one thing it deliberately cannot do: fetch.

The core is a compiled Rust library shared with the other clients; network
access belongs to the host, so the VCEK arrives as an argument.
"""

from __future__ import annotations

import hashlib
import os
import time
from dataclasses import dataclass
from typing import Any, Dict, Optional, Sequence

import httpx

from ._core import (
    AttestationError,
    check_raw_tcb,
    check_tcb,
    raw_report_facts,
    raw_vcek_url,
    report_facts,
    vcek_url,
    verify,
)
from ._core import verify_raw_report as _verify_raw_report
from ._net import new_client

__all__ = [
    "AttestationError",
    "TcbFloor",
    "raw_report_facts",
    "raw_vcek_url",
    "report_facts",
    "verify_certificate",
    "verify_raw_report",
    "vcek_cache_dir",
]

#: AMD asks for roughly one request per second per address, and says so with a 429.
_RETRY_DELAYS = (1.0, 3.0, 7.0)


@dataclass(frozen=True)
class TcbFloor:
    """Minimum acceptable platform firmware.

    A chip running firmware with a known escape still gets a valid VCEK, so the
    signature chain alone cannot answer "is this platform patched". The floor is
    policy, so it is the caller's, and it has to be raised whenever AMD
    publishes an SEV firmware advisory.
    """

    bootloader: int
    tee: int
    snp: int
    microcode: int
    #: FMC firmware, which only Turin and later have; ignored on other CPUs.
    fmc: Optional[int] = None


def vcek_cache_dir() -> str:
    """Per-user: a VCEK read from a directory others can write to would let them
    choose which certificate is checked."""
    base = os.environ.get("XDG_CACHE_HOME") or os.path.join(os.path.expanduser("~"), ".cache")
    return os.path.join(base, "libertai-vcek")


def _cache_path(url: str) -> str:
    name = hashlib.sha256(url.encode()).hexdigest()[:32]
    return os.path.join(vcek_cache_dir(), f"{name}.der")


def _load_vcek(url: str, client: httpx.Client) -> bytes:
    """VCEKs are public certificates whose signature is checked before use, so
    caching them on disk costs nothing and keeps a restarting process out of
    AMD's rate limit."""
    path = _cache_path(url)
    try:
        with open(path, "rb") as f:
            return f.read()
    except OSError:
        pass

    last = ""
    for attempt in range(len(_RETRY_DELAYS) + 1):
        res = client.get(url)
        if res.status_code == 200:
            try:
                os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
                with open(path, "wb") as f:
                    f.write(res.content)
            except OSError:
                # A read-only or full disk costs a round trip, not correctness.
                pass
            return res.content
        last = f"AMD KDS returned {res.status_code}"
        if not (res.status_code == 429 or res.status_code >= 500) or attempt >= len(_RETRY_DELAYS):
            break
        time.sleep(_RETRY_DELAYS[attempt])
    raise AttestationError(f"{last} for {url}")


def verify_certificate(
    cert_der: bytes,
    measurements: Sequence[str],
    *,
    tcb_floor: Optional[TcbFloor] = None,
    client: Optional[httpx.Client] = None,
) -> str:
    """Establish that this certificate belongs to a guest AMD endorses, that is
    not debuggable, that serves the key it attests to, and that booted one of
    the published images. Returns the measurement that matched."""
    url = vcek_url(cert_der)
    vcek = _load_vcek(url, client or new_client())
    matched = verify(cert_der, vcek, list(measurements))
    if tcb_floor is not None:
        check_tcb(
            cert_der,
            tcb_floor.bootloader,
            tcb_floor.tee,
            tcb_floor.snp,
            tcb_floor.microcode,
            tcb_floor.fmc,
        )
    return matched


def verify_raw_report(
    report: bytes,
    *,
    vcek: Optional[bytes] = None,
    tcb_floor: Optional[TcbFloor] = None,
    client: Optional[httpx.Client] = None,
) -> Dict[str, Any]:
    """Establish that a bare 1184-byte SNP report was signed by AMD, with the
    VCEK issued for its chip and TCB, for a guest that is not debuggable, and
    that its platform meets ``tcb_floor``. Returns the report's facts as a dict:
    ``version``, ``product``, ``measurement``, ``report_data``, ``host_data``,
    ``vmpl``, ``policy`` (an int), ``debug_allowed``, ``smt_allowed``,
    ``chip_id``, ``reported_tcb``, ``launch_tcb``. Raises ``AttestationError``.

    The VCEK is fetched from AMD (and cached) unless ``vcek`` is given.

    A valid signature only says that *some* SEV-SNP guest produced the bytes.
    Still the caller's to check:

    - ``measurement`` is one the V-PROGRAM message publishes
      (``verification.measurements[].registers.launch``), read from a message
      whose hash was checked;
    - ``report_data`` commits to what the guest was meant to bind (a key, an
      address, a nonce), or a genuine report can be replayed;
    - a firmware floor, via ``tcb_floor`` (``fmc`` applies to Turin only);
    - ``vmpl == 0`` when the report must come from the guest kernel.

    ``raw_report_facts`` decodes the same dict without verifying anything.
    """
    if vcek is None:
        vcek = _load_vcek(raw_vcek_url(report), client or new_client())
    facts = _verify_raw_report(report, vcek)
    if tcb_floor is not None:
        check_raw_tcb(
            report,
            tcb_floor.bootloader,
            tcb_floor.tee,
            tcb_floor.snp,
            tcb_floor.microcode,
            tcb_floor.fmc,
        )
    return facts
