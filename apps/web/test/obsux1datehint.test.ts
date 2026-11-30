import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { stripCssComments, stripJsComments } from "./support/source";

// OBS-UX-1 D4: the line under the date range is a hint. Only an error is written in the error colour.
describe("OBS-UX-1 D4: the date range hint is not an error", () => {
  const css = stripCssComments(readFileSync(join(__dirname, "../src/access-events-workspace.css"), "utf8"));
  const page = stripJsComments(readFileSync(join(__dirname, "../src/pages/AccessEvents.tsx"), "utf8"));
  const rules = css.split("}").map((rule) => rule.trim()).filter((rule) => rule.startsWith(".event-filter-options form > p"));

  it("colours only the alert", () => {
    const danger = rules.filter((rule) => rule.includes("--tnx-danger"));
    expect(danger).toHaveLength(1);
    expect(danger[0].startsWith('.event-filter-options form > p[role="alert"]')).toBe(true);
  });

  it("keeps the hint in the secondary colour and the error as an alert", () => {
    expect(page).toContain('<p role="alert">{rangeError}</p>');
    expect(page).toContain('<p className="event-muted">Whole days in your time zone');
    expect(css).toContain(".event-muted { color:var(--tnx-text-secondary); }");
  });
});
