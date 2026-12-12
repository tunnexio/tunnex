import { useState, type ReactNode } from "react";
import { Button, Field, Input } from "./ui";
import { unmapConfirmSatisfied } from "../lib/idpsyncview";

/** The look of a control that starts a removal: the one the un-map control of a synced group has. */
export const REMOVE_TRIGGER_CLASS =
  "rounded border border-danger/40 px-2 py-0.5 text-xs text-danger disabled:cursor-not-allowed disabled:opacity-50";

/**
 * The confirmation of a removal (SSO-UX-1 D16), in the dialog the removal was asked for in.
 *
 * It is the un-map confirmation made into a component: what will happen, said before it happens, and
 * the name of the thing typed to arm the button (`unmapConfirmSatisfied`, the same helper). It owns
 * only what was typed. The caller does the request and shows a refusal in its dialog's error slot.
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
  /** What has to be typed. */
  confirmName: string;
  actionLabel: string;
  busyLabel: string;
  busy: boolean;
  /** Something the confirmation depends on is not known yet, so the button stays disabled. */
  blocked?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
  /** Shown above the consequences: what the removal affects right now. */
  children?: ReactNode;
  "data-testid"?: string;
}) {
  const [typed, setTyped] = useState("");
  return (
    <div
      className="mt-3 rounded-lg border border-danger/40 bg-danger/5 p-3"
      data-testid={testId}
    >
      <p className="text-sm text-slate-200">{question}</p>
      {children}
      <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-400">
        {consequences.map((c) => (
          <li key={c}>{c}</li>
        ))}
      </ul>
      <div className="mt-3 space-y-2">
        <Field label={`Type ${confirmName} to confirm`}>
          <Input
            value={typed}
            autoComplete="off"
            onChange={(e) => setTyped(e.target.value)}
          />
        </Field>
        <div className="flex gap-2">
          <Button
            type="button"
            disabled={busy || blocked || !unmapConfirmSatisfied(typed, confirmName)}
            onClick={onConfirm}
          >
            {busy ? busyLabel : actionLabel}
          </Button>
          <Button type="button" onClick={onCancel}>
            Cancel
          </Button>
        </div>
      </div>
    </div>
  );
}
