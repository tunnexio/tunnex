import { afterEach, describe, expect, it } from "vitest";
import { cleanup, render } from "@testing-library/react";
import { ModelApiId } from "../src/components/HelpTooltip";

afterEach(() => cleanup());

// AI-UX-2 D7: the table shows the id a caller must send when it differs from the short name.
describe("model API id", () => {
  it("shows the provider-prefixed id", () => {
    const { container } = render(<ModelApiId model="gemini/gemini-flash-lite-latest" />);
    expect(container.querySelector("code.ai-model-api-id")?.textContent).toBe("gemini/gemini-flash-lite-latest");
  });
  it("keeps a nested provider path whole", () => {
    const { container } = render(<ModelApiId model="openrouter/anthropic/claude-opus-4.5" />);
    expect(container.textContent).toBe("openrouter/anthropic/claude-opus-4.5");
  });
  it("adds nothing when the name is already the id", () => {
    const { container } = render(<ModelApiId model="llama3" />);
    expect(container.innerHTML).toBe("");
  });
});
