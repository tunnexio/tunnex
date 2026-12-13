import { useEffect, useRef, useState, type ReactNode } from "react";
import { Button, Field, Input } from "./ui";
import { unmapConfirmSatisfied } from "../lib/idpsyncview";

/** A quiet destructive control that starts a removal, for a dialog's button row. */
export const REMOVE_LINK_CLASS =
  "rounded px-1 py-1 text-xs font-medium text-danger hover:underline focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-danger/60 disabled:cursor-not-allowed disabled:opacity-50 disabled:no-underline";

/**
 * The confirmation of a removal or an un-mapping (SSO-UX-1 D16).
 *
 * ⛔ A CONFIRMATION IS ITS OWN STEP. It was appended under the form it belongs to, at the bottom of a
 * dialog body that scrolls: only its first lines were on screen, and the field to type in and the
 * button were below the fold. The caller now shows it INSTEAD of the form, so it is short enough to
 * fit; "Back" returns to the form, and focus moves to the question when it opens.
 *
 * What it asks is unchanged: what will happen, said before it happens, and the name of the thing
 * typed to arm the button (`unmapConfirmSatisfied`). It owns only what was typed. The caller does the
 * request and shows a refusal in its dialog's error slot.
 */
export function ConfirmRemoval({
  question,
  consequences,
  confirmName,
  actionLabel,
  busyLabel,
  busy,
  blocked = false,
  onConfirm,
  onCancel,
  children,
  "data-testid": testId,
}: {
  /** "Remove Microsoft sign-in?" */
  question: string;
  consequences: readonly string[];
  /**
   * What has to be typed. Left out for a step that takes something away without deleting anything
   * (turning sign-in off): the consequences are said, and the button is armed.
   */
  confirmName?: string;
  actionLabel: string;
  busyLabel: string;
  busy: boolean;
  /** Something the confirmation depends on is not known yet, so the button stays disabled. */
  blocked?: boolean;
  onConfirm: () => void;
  /** "Back": returns to the form without doing anything. */
  onCancel: () => void;
  /** Shown above the consequences: what the removal affects right now. */
  children?: ReactNode;
  "data-testid"?: string;
}) {
  const [typed, setTyped] = useState("");
  const heading = useRef<HTMLHeadingElement>(null);
  useEffect(() => {
    heading.current?.focus();
  }, []);
  return (
    <div
      className="rounded-lg border border-danger/40 bg-danger/5 p-3"
      data-testid={testId}
    >
      <h3
        ref={heading}
        tabIndex={-1}
        className="text-sm font-medium text-slate-200 focus:outline-none"
      >
        {question}
      </h3>
      {children}
      <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-400">
        {consequences.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="mt-3 space-y-2">
        {confirmName !== undefined && (
          <Field label={`Type ${confirmName} to confirm`}>
            <Input
              value={typed}
              autoComplete="off"
              onChange={(e) => setTyped(e.target.value)}
            />
          </Field>
        )}
        <div className="flex gap-2">
          <Button
            type="button"
            disabled={
              busy ||
              blocked ||
              (confirmName !== undefined && !unmapConfirmSatisfied(typed, confirmName))
            }
            onClick={onConfirm}
          >
            {busy ? busyLabel : actionLabel}
          </Button>
          <Button type="button" variant="ghost" disabled={busy} onClick={onCancel}>
            Back
          </Button>
        </div>
      </div>
    </div>
  );
}
