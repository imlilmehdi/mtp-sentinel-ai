import { test } from "node:test";
import assert from "node:assert/strict";
import { digestText, criticalAlertText, type VulnItem } from "../src/security-updates.ts";

const item: VulnItem = {
  id: "CVE-2026-1234", title: "Remote code execution in Example", product: "Example Android",
  date: "2026-12-29", danger: "مهاجم از راه دور دستور اجرا می‌کند.", fix: "به‌روز کن.",
  critical: true, android: true, source: "CISA", url: "https://nvd.nist.gov/vuln/detail/CVE-2026-1234",
};

test("digest is simple Persian with danger and fix", () => {
  const t = digestText([item], ["CISA"], new Set([item.id]));
  assert.match(t, /آپدیت امنیتی روزانه/);
  assert.match(t, /چه خطری دارد/);
  assert.match(t, /چطور درستش کن/);
  assert.match(t, /POC/);
});

test("critical alert only for critical fresh items", () => {
  assert.match(criticalAlertText([item])!, /هشدار فوری/);
  assert.equal(criticalAlertText([{ ...item, critical: false }]), null);
});

test("empty digest is honest", () => {
  assert.match(digestText([], []), /چیز مهم تازه‌ای/);
});
