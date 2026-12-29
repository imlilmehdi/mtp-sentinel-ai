import type { ScanResult } from "../scanners/passive.ts";
import type { FileReport } from "../telegram/analyze.ts";
import { simpleScanReport, simpleFileReport, TECHNICAL_MARKER } from "./simple.ts";

const stamp = () => new Date().toISOString();

export function scanReportMarkdown(scan: ScanResult, jobId: string): string {
  const simple = simpleScanReport(scan);
  const lines = [
    `# [ MTP SENTINEL AI ] گزارش اسکن پسیو`,
    ``,
    `- Job: ${jobId}`,
    `- تاریخ: ${stamp()}`,
    `- هدف: ${scan.target}`,
    `- وضعیت HTTP: ${scan.status} | HTTPS: ${scan.https ? "بله" : "خیر"}`,
    `- تکنولوژی‌ها: ${scan.technologies.join(", ") || "نامشخص"}`,
    ``,
    `## یافته‌ها (${scan.findings.length})`,
  ];
  if (!scan.findings.length) lines.push("- یافته‌ای در چک‌های پسیو هدرها نبود. این به معنی امن بودن کامل نیست.");
  for (const f of scan.findings) {
    lines.push(`- [${f.severity.toUpperCase()}] ${f.title}${f.cwe ? ` (${f.cwe})` : ""}`,
      `  - شواهد: ${f.evidence}`,
      `  - رفع: ${f.remediation}`);
  }
  lines.push("", `> ${scan.note}`);
  return simple + TECHNICAL_MARKER + lines.join("\n");
}

export function fileReportMarkdown(report: FileReport, fileName: string, jobId: string): string {
  return simpleFileReport(report, fileName) + TECHNICAL_MARKER + [
    `# [ MTP SENTINEL AI ] گزارش تحلیل فایل`,
    ``,
    `- Job: ${jobId}`,
    `- تاریخ: ${stamp()}`,
    `- فایل: ${fileName}`,
    ``,
    ...report.lines,
    ``,
    `## یافته‌ها (${report.findings.length})`,
    ...report.findings.map((f) => `- ${f}`),
    ``,
    `> تحلیل استاتیک داخل Worker است؛ هیچ کدی اجرا نشد. اجرای واقعی نیازمند runner ایزوله است.`,
  ].join("\n");
}

export function runnerReportMarkdown(tool: string, target: string, jobId: string, output: string, meta: { exitCode?: number; durationMs?: number } = {}): string {
  return [
    `# [ MTP SENTINEL AI ] گزارش اجرای ابزار ${tool}`,
    ``,
    `- Job: ${jobId}`,
    `- تاریخ: ${stamp()}`,
    `- ابزار: ${tool}`,
    `- هدف/ورودی: ${target}`,
    ...(meta.exitCode !== undefined ? [`- exit code: ${meta.exitCode}`] : []),
    ...(meta.durationMs !== undefined ? [`- مدت اجرا: ${meta.durationMs}ms`] : []),
    ``,
    `## خروجی runner`,
    "```",
    output.slice(0, 30000) || "(خروجی خالی بود)",
    "```",
  ].join("\n");
}

export function genericReportMarkdown(title: string, body: string, jobId?: string): string {
  return [`# [ MTP SENTINEL AI ] ${title}`, ``, ...(jobId ? [`- Job: ${jobId}`] : []),
    `- تاریخ: ${stamp()}`, ``, body].join("\n");
}
