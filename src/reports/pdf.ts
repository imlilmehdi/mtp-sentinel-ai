/**
 * Minimal, dependency-free PDF writer (PDF 1.4, Helvetica / WinAnsi).
 *
 * Honest limitation: a Worker has no Persian font to embed and no text
 * shaping, so Persian glyphs cannot be rendered faithfully here. The PDF
 * therefore carries an ASCII summary (title, ids, target, severities, CWE,
 * URLs, numbers); the full Persian text always lives in the Markdown report.
 * Non-ASCII characters are dropped, never faked.
 */

export function pdfSafeLine(line: string): string {
  return line
    .replace(/[^\x20-\x7E]/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function wrap(line: string, width = 96): string[] {
  if (line.length <= width) return [line];
  const out: string[] = [];
  let rest = line;
  while (rest.length > width) {
    let cut = rest.lastIndexOf(" ", width);
    if (cut < 20) cut = width;
    out.push(rest.slice(0, cut));
    rest = rest.slice(cut).trimStart();
  }
  if (rest) out.push(rest);
  return out;
}

/** Extract the ASCII-carrying lines of a (possibly Persian) markdown report. */
export function markdownToPdfLines(markdown: string): string[] {
  const lines: string[] = [];
  let omitted = 0;
  for (const raw of markdown.split("\n")) {
    const safe = pdfSafeLine(raw.replace(/^#+\s*/, "").replace(/\*\*/g, ""));
    // Keep a line only if it carries real ASCII content (ids, urls, codes…).
    if ((safe.match(/[A-Za-z0-9]/g) || []).length >= 3) lines.push(...wrap(safe));
    else if (raw.trim()) omitted++;
  }
  lines.push("", "----", "Note: this PDF is an ASCII summary generated inside the Worker",
    "(no Persian font/shaping available there). The full Persian report is the .md file.");
  if (omitted) lines.push(`Persian-only lines omitted from this PDF: ${omitted} (present in the .md report).`);
  return lines;
}

function esc(s: string): string {
  return s.replace(/\\/g, "\\\\").replace(/\(/g, "\\(").replace(/\)/g, "\\)");
}

export function generatePdf(title: string, lines: string[]): Uint8Array {
  const safeTitle = pdfSafeLine(title) || "MTP Sentinel AI Report";
  const body: string[] = [];
  for (const l of lines) body.push(...wrap(pdfSafeLine(l)));
  const perPage = 44;
  const pages: string[][] = [];
  for (let i = 0; i < Math.max(1, body.length); i += perPage) pages.push(body.slice(i, i + perPage));
  if (!pages.length) pages.push([]);

  const objects: string[] = [];
  // 1 catalog, 2 pages, 3 font; then per page: page obj + content obj.
  const pageObjNums = pages.map((_, i) => 4 + i * 2);
  objects[1] = `<< /Type /Catalog /Pages 2 0 R >>`;
  objects[2] = `<< /Type /Pages /Kids [${pageObjNums.map((n) => `${n} 0 R`).join(" ")}] /Count ${pages.length} >>`;
  objects[3] = `<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>`;
  pages.forEach((pageLines, i) => {
    const pageNum = pageObjNums[i];
    const contentNum = pageNum + 1;
    objects[pageNum] =
      `<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 3 0 R >> >> /Contents ${contentNum} 0 R >>`;
    const ops: string[] = ["BT", "/F1 15 Tf", `48 790 Td`, `(${esc(i === 0 ? safeTitle : `${safeTitle} (p.${i + 1})`)}) Tj`, "/F1 10 Tf", "0 -26 Td"];
    for (const l of pageLines) ops.push(`(${esc(l) || " "}) Tj`, "0 -15 Td");
    ops.push("ET");
    const stream = ops.join("\n");
    objects[contentNum] = `<< /Length ${stream.length} >>\nstream\n${stream}\nendstream`;
  });

  let pdf = "%PDF-1.4\n";
  const offsets: number[] = [0];
  const maxObj = 3 + pages.length * 2;
  for (let n = 1; n <= maxObj; n++) {
    offsets[n] = pdf.length; // ASCII-only content => char offset == byte offset
    pdf += `${n} 0 obj\n${objects[n]}\nendobj\n`;
  }
  const xrefAt = pdf.length;
  pdf += `xref\n0 ${maxObj + 1}\n0000000000 65535 f \n`;
  for (let n = 1; n <= maxObj; n++) pdf += `${String(offsets[n]).padStart(10, "0")} 00000 n \n`;
  pdf += `trailer\n<< /Size ${maxObj + 1} /Root 1 0 R >>\nstartxref\n${xrefAt}\n%%EOF\n`;
  return new TextEncoder().encode(pdf);
}

export function reportPdf(title: string, markdown: string): Uint8Array {
  return generatePdf(title, markdownToPdfLines(markdown));
}
