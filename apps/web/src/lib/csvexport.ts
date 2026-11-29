// OBS-UX-1 D9: events as a CSV file, read through the same API the page reads.

/** The most rows one export holds. More than this is a job for a narrower date range. */
export const EXPORT_ROW_LIMIT = 5000;

/**
 * One CSV cell. Quoted when it must be, and a value a spreadsheet would run as a formula is written
 * as text: audit details and names are chosen by people, and "=HYPERLINK(...)" must stay a string.
 */
export function csvCell(value: unknown): string {
  let text = value == null ? "" : typeof value === "string" ? value : typeof value === "number" || typeof value === "boolean" ? String(value) : JSON.stringify(value);
  if (/^[=+\-@\t\r]/.test(text)) text = `'${text}`;
  return /[",\r\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

export function toCSV(header: readonly string[], rows: readonly (readonly unknown[])[]): string {
  return [header, ...rows].map((row) => row.map(csvCell).join(",")).join("\r\n") + "\r\n";
}

export type ExportPage<Row, Cursor> = { ok: true; rows: Row[]; next: Cursor | null } | { ok: false; error: string };
export type ExportResult<Row> = { ok: true; rows: Row[]; truncated: boolean } | { ok: false; error: string };

/**
 * Reads pages until the feed ends or the limit is reached. `truncated` is true only when the server
 * returned a row beyond the limit, never as a guess from a full last page.
 */
export async function collectForExport<Row, Cursor>(
  read: (cursor: Cursor | null) => Promise<ExportPage<Row, Cursor>>,
  limit = EXPORT_ROW_LIMIT,
): Promise<ExportResult<Row>> {
  const rows: Row[] = [];
  let cursor: Cursor | null = null;
  for (;;) {
    const page = await read(cursor);
    if (!page.ok) return page;
    rows.push(...page.rows);
    if (rows.length > limit) return { ok: true, rows: rows.slice(0, limit), truncated: true };
    if (rows.length === limit) {
      // A full last page does not say whether anything follows it: ask.
      const after = page.next === null ? null : await read(page.next);
      if (after && !after.ok) return after;
      return { ok: true, rows, truncated: !!after && after.rows.length > 0 };
    }
    if (page.next === null || page.rows.length === 0) return { ok: true, rows, truncated: false };
    cursor = page.next;
  }
}

/** What the page says after an export. */
export function exportNote(count: number, truncated: boolean, noun = "events"): string {
  if (truncated) return `Exported the newest ${count.toLocaleString("en-US")} ${noun}. More match these filters; narrow the dates to export the rest.`;
  return count === 0 ? `No ${noun} match these filters, so nothing was exported.` : `Exported ${count.toLocaleString("en-US")} ${noun}.`;
}

/** Hands the file to the browser. The name carries the day so two exports do not overwrite each other. */
export function downloadCSV(name: string, csv: string): void {
  // The byte order mark makes spreadsheet programs read the file as UTF-8.
  const url = URL.createObjectURL(new Blob(["﻿", csv], { type: "text/csv;charset=utf-8" }));
  const link = document.createElement("a");
  link.href = url;
  link.download = `${name}-${new Date().toISOString().slice(0, 10)}.csv`;
  document.body.appendChild(link);
  link.click();
  link.remove();
  URL.revokeObjectURL(url);
}
