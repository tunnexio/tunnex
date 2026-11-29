import { describe, expect, it } from "vitest";
import { aiProbeFailure, retryAfterSeconds } from "../src/lib/aiProbeFailure";

// AI-UX-2 D1: a Tunnex 429 says how long to wait and is not blamed on the provider.
describe("connection test limit", () => {
  it("reads Retry-After as whole seconds and ignores anything else", () => {
    expect(retryAfterSeconds("17")).toBe(17);
    expect(retryAfterSeconds(" 1 ")).toBe(1);
    for (const bad of [null, undefined, "", "0", "-3", "1.5", "soon", "99999", "Wed, 21 Oct 2026 07:28:00 GMT"]) expect(retryAfterSeconds(bad)).toBeUndefined();
  });

  it("tells the administrator when to retry", () => {
    const timed = aiProbeFailure(429, undefined, "ai_provider_probe_limited", 17);
    expect(timed.title).toBe("Connection test failed · Tunnex HTTP 429");
    expect(timed.description).toBe("Tunnex limits how often connection tests can run. Try again in 17 seconds. Nothing was sent to the provider.");
    expect(aiProbeFailure(429, undefined, "ai_provider_probe_limited", 1).description).toContain("Try again in 1 second.");
    expect(aiProbeFailure(429).description).toBe("Tunnex limits how often connection tests can run. Wait a minute and retry. Nothing was sent to the provider.");
  });

  it("keeps the provider's own rate limit apart", () => {
    const provider = aiProbeFailure(200, { source: "provider", kind: "http_error", http_status: 429 });
    expect(provider.title).toBe("Connection test failed · Provider HTTP 429");
    expect(provider.description).toBe("The provider rate limit or quota was exceeded. Check quota and retry later.");
  });
});
