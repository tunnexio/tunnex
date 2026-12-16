import { describe, expect, it } from "vitest";
import { groupRepeatedDenies, type AccessEvent } from "../src/lib/flowlogview";

const at = (seconds: number) => new Date(Date.UTC(2026, 11, 16, 15, 0, 0) + seconds * 1000).toISOString();
const deny = (id: string, seconds: number, port = 8080, decision: AccessEvent["decision"] = "deny") =>
  ({ id, decision, src_ip: "10.99.0.1", dst_ip: "10.20.0.20", dst_port: port, protocol: "tcp", occurred_at: at(seconds), created_at: at(seconds) }) as AccessEvent;

// SMOKE-FIX-1 F4: four blocked attempts (a SYN and its retransmits each) read as one row with a count.
describe("groupRepeatedDenies", () => {
  it("groups the same connection's repeats, newest first", () => {
    const rows = Array.from({ length: 16 }, (_, i) => deny(`d${i}`, 60 - i * 3));
    const groups = groupRepeatedDenies(rows);
    expect(groups).toHaveLength(1);
    expect(groups[0].count).toBe(16);
    expect(groups[0].event.id).toBe("d0");
    expect(groups[0].oldest).toBe(at(15));
  });
  it("keeps a different port, a long pause, and allows apart", () => {
    const groups = groupRepeatedDenies([deny("a", 300), deny("b", 299, 80), deny("c", 298, 80), deny("d", 100, 80), deny("e", 99, 80, "allow"), deny("f", 98, 80, "allow")]);
    expect(groups.map((g) => g.count)).toEqual([1, 2, 1, 1, 1]);
  });
  it("never groups flood aggregates or gaps", () => {
    expect(groupRepeatedDenies([deny("a", 3, 80, "deny_aggregate"), deny("b", 2, 80, "deny_aggregate"), deny("c", 1, 80, "gap")])).toHaveLength(3);
  });
});
