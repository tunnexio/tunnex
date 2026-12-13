import { useState } from "react";
import { Button } from "./ui";

export const COPIED_NOTICE = "Copied to clipboard.";
export const COPY_FAILED_NOTICE = "Select the address and copy it manually.";

/**
 * A value an administrator carries to another console (a redirect URI, a sign-in link), read-only, with
 * a Copy button and a sentence that says whether the copy happened.
 *
 * One component for the connection wizard and the Google and Microsoft dialogs (SSO-UX-1 D4). `variant`
 * is only the look: "sso" is the wizard's own stylesheet, "field" is the settings dialogs'. A caller
 * that already has a place for the sentence takes it through `onNotice`; otherwise it is shown under
 * the value.
 */
export function CopyableValue({
  value,
  label = "Copy",
  variant = "field",
  onNotice,
  "data-testid": testId,
}: {
  value: string;
  label?: string;
  variant?: "field" | "sso";
  onNotice?: (notice: string) => void;
  "data-testid"?: string;
}) {
  const [notice, setNotice] = useState("");
  async function copy() {
    let result = COPIED_NOTICE;
    try {
      await navigator.clipboard.writeText(value);
    } catch {
      result = COPY_FAILED_NOTICE;
    }
    if (onNotice) onNotice(result);
    else setNotice(result);
  }
  if (variant === "sso")
    return (
      <>
        <div className="sso-copy">
          <code data-testid={testId}>{value}</code>
          <button type="button" onClick={() => void copy()}>
            {label}
          </button>
        </div>
        {!onNotice && notice && <p role="status">{notice}</p>}
      </>
    );
  return (
    <div>
      <div className="flex items-center gap-2 rounded-md border border-line px-3 py-2">
        <code
          data-testid={testId}
          className="min-w-0 flex-1 select-all break-all font-mono text-xs text-ink-body"
        >
          {value}
        </code>
        <Button type="button" variant="ghost" onClick={() => void copy()}>
          {label}
        </Button>
      </div>
      {!onNotice && notice && (
        <p role="status" className="mt-1 text-xs text-ink-tertiary">
          {notice}
        </p>
      )}
    </div>
  );
}
