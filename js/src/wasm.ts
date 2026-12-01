/**
 * The verification core, compiled to WebAssembly. Everything security-critical
 * lives behind this boundary so that each client language wraps one
 * implementation instead of writing its own.
 */
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);

export interface ReportFacts {
  product: string;
  measurement: string;
  chipId: string;
  reportData: string;
  debugAllowed: boolean;
  smtAllowed: boolean;
  reportedTcb: Tcb;
}

export interface Tcb {
  bootloader: number;
  tee: number;
  snp: number;
  microcode: number;
  /** Turin and later only. */
  fmc?: number;
}

/** What a bare SNP report states. Hex fields are lowercase. */
export interface RawReportFacts {
  version: number;
  product: string;
  measurement: string;
  reportData: string;
  hostData: string;
  vmpl: number;
  /** The 64-bit guest policy, hex: a JS number cannot hold every u64. */
  policy: string;
  debugAllowed: boolean;
  smtAllowed: boolean;
  chipId: string;
  reportedTcb: Tcb;
  launchTcb: Tcb;
}

interface Core {
  verify(cert: Uint8Array, vcek: Uint8Array, expected: string[]): string;
  vcekUrl(cert: Uint8Array): string;
  checkTcb(
    cert: Uint8Array,
    bl: number,
    tee: number,
    snp: number,
    ucode: number,
    fmc?: number,
  ): void;
  reportFacts(cert: Uint8Array): ReportFacts;
  verifyAlephMessage(messageJson: string, sender?: string): string;
  verifyRawReport(report: Uint8Array, vcek: Uint8Array): RawReportFacts;
  rawReportFacts(report: Uint8Array): RawReportFacts;
  rawVcekUrl(report: Uint8Array): string;
  checkRawTcb(
    report: Uint8Array,
    bl: number,
    tee: number,
    snp: number,
    ucode: number,
    fmc?: number,
  ): void;
}

const core = require("../vendor/node/cic.js") as Core;

export const {
  verify,
  vcekUrl,
  checkTcb,
  reportFacts,
  verifyAlephMessage,
  verifyRawReport,
  rawReportFacts,
  rawVcekUrl,
  checkRawTcb,
} = core;
