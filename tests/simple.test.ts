import { test } from "node:test";
import assert from "node:assert/strict";
import { simpleScanReport, simpleFileReport, wantsTechnical, wantsSimple } from "../src/reports/simple.ts";
import { scanReportMarkdown } from "../src/reports/report.ts";

const scan = {
  target: "https://www.mahditorkamanpari.ir/", status: 200, https: true,
  technologies: [], note: "note",
  findings: [
    { title: "HSTS وجود ندارد", severity: "medium" as const, cwe: "CWE-319", evidence: "x", remediation: "y" },
    { title: "رکورد CAA وجود ندارد", severity: "info" as const, cwe: "CWE-295", evidence: "x", remediation: "y" },
    { title: "Cross-Origin-Opener-Policy وجود ندارد", severity: "info" as const, evidence: "x", remediation: "y" },
    { title: "افشای Server header", severity: "info" as const, evidence: "x", remediation: "y" },
    { title: "security.txt وجود ندارد", severity: "info" as const, evidence: "x", remediation: "y" },
  ],
};

test("simple scan report: where/danger/fix, no CWE jargon", () => {
  const r = simpleScanReport(scan);
  assert.match(r, /کجاست/); assert.match(r, /چه خطری داره/); assert.match(r, /چطور درستش کن/);
  assert.doesNotMatch(r, /CWE/);
  assert.match(r, /جزئیات فنی/);
});

test("stored report: simple first, technical after marker", () => {
  const md = scanReportMarkdown(scan, "JOB1");
  assert.ok(md.indexOf("کجاست") < md.indexOf("جزئیات فنی (فقط"));
  assert.match(md.slice(md.indexOf("جزئیات فنی (فقط")), /CWE-319/);
});

test("simple file report explains danger and fix", () => {
  const r = simpleFileReport({ title: "t", lines: [], findings: ["🔴 راز هاردکد پیدا شد"] }, "app.zip");
  assert.match(r, /چه خطری داره/); assert.match(r, /چطور درستش کن/);
});

test("technical/simple requests detected", () => {
  assert.equal(wantsTechnical("جزئیات فنی رو بفرست"), true);
  assert.equal(wantsSimple("ساده بگو نفهمیدم"), true);
  assert.equal(wantsTechnical("سلام"), false);
});
