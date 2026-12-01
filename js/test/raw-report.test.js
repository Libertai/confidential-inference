// Raw-report fixtures live once, in core/tests/fixtures (see
// core/tests/raw_report.rs for how they were captured).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import {
  AttestationError,
  rawReportFacts,
  rawVcekUrl,
  verifyRawReport,
} from "../dist/verify.js";

const core = (name) =>
  new Uint8Array(readFileSync(new URL(`../../core/tests/fixtures/${name}`, import.meta.url)));
const report = core("raw-report.bin");
const vcek = core("raw-report-vcek.der");
const otherVcek = new Uint8Array(readFileSync(new URL("fixtures/vcek.der", import.meta.url)));
// EPYC-Genoa `launch` register the V-PROGRAM message published.
const LAUNCH =
  "67d5425b5ea14473bbe32cbcb4a96bce38914a2582dfc8ce9ebf3e927760b1d78b8db6096d3c47109c3d8f8acadfc73e";
// REPORT_DATA the guest requested.
const REPORT_DATA =
  "1a0f62792e68bb0734ff86eb03b0072ece869b8c4bf051d7cced89e027d13f854259384ffae36b62c6f85fa61ab2c5b76166703a7370696b653a763130303030";

// Nothing here may reach AMD: the fixture VCEK is the only one these tests use.
const cache = { get: () => vcek, set: () => {} };

test("AMD endorses the bare report", async () => {
  const facts = await verifyRawReport(report, { cache });
  assert.equal(facts.product, "Genoa");
  assert.equal(facts.version, 3);
  assert.equal(facts.measurement, LAUNCH);
  assert.equal(facts.reportData, REPORT_DATA);
  assert.equal(facts.vmpl, 0);
  assert.equal(facts.policy, "0x30000");
  assert.equal(facts.debugAllowed, false);
  assert.deepEqual(facts.reportedTcb, { bootloader: 8, tee: 0, snp: 23, microcode: 21 });
});

test("unverified facts match verified ones", async () => {
  assert.deepEqual(rawReportFacts(report), await verifyRawReport(report, { vcek }));
});

test("the VCEK URL names the chip", () => {
  assert.match(rawVcekUrl(report), /^https:\/\/kdsintf\.amd\.com\/vcek\/v1\/Genoa\/791b6afa/);
});

test("a flipped bit loses AMD's signature", async () => {
  const forged = Uint8Array.from(report);
  forged[0x90] ^= 1;
  await assert.rejects(verifyRawReport(forged, { vcek }), /AMD does not endorse/);
});

test("another chip's VCEK is refused", async () => {
  await assert.rejects(verifyRawReport(report, { vcek: otherVcek }), /AMD does not endorse/);
});

test("anything but one report is refused", async () => {
  const long = new Uint8Array(report.length + 1);
  long.set(report);
  for (const bytes of [report.subarray(1), long, new Uint8Array()]) {
    await assert.rejects(verifyRawReport(bytes, { vcek }), /expected 1184/);
    assert.throws(() => rawReportFacts(bytes), AttestationError);
  }
});

test("a platform below the firmware floor is refused", async () => {
  await assert.rejects(
    verifyRawReport(report, {
      vcek,
      tcbFloor: { bootloader: 8, tee: 0, snp: 24, microcode: 21 },
    }),
    /firmware is/,
  );
});
