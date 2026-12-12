import { useId, useState } from "react";
import {
  PROVIDER_NEEDS,
  SSO_SETUP_GUIDE_URL,
  type ProviderNeedsKey,
} from "../lib/ssoview";

/** The guide on the website. It opens in a new tab: the dialog behind it holds a half-typed credential. */
export function SetupGuideLink() {
  return (
    <a
      href={SSO_SETUP_GUIDE_URL}
      target="_blank"
      rel="noopener noreferrer"
      className="text-xs font-medium text-accent-400 hover:underline"
    >
      Setup guide
    </a>
  );
}

/**
 * SSO-UX-1 D12: what has to be set at the provider, above the fields, so a dialog can be filled in
 * without the documentation open. The list itself is in lib/ssoview.
 *
 * It is open for a first configuration, which is when it is read. Once a configuration is saved it is
 * collapsed to its header (`collapsed`): the list had pushed the dialog's own fields and actions
 * below the fold for someone who came to change one thing. The header is a button that opens it, and
 * the guide stays in reach either way.
 */
export function ProviderNeeds({
  kind,
  collapsed = false,
}: {
  kind: ProviderNeedsKey;
  collapsed?: boolean;
}) {
  const [open, setOpen] = useState(!collapsed);
  const listId = useId();
  return (
    <div
      className="rounded-md border border-line px-3 py-2"
      data-testid={`provider-needs-${kind}`}
    >
      <div className="flex items-center justify-between gap-3">
        <button
          type="button"
          aria-expanded={open}
          aria-controls={listId}
          onClick={() => setOpen((v) => !v)}
          className="flex items-center gap-1.5 text-left text-xs font-medium text-ink-body hover:underline"
        >
          <span aria-hidden="true" className="inline-block w-3 text-ink-tertiary">
            {open ? "▾" : "▸"}
          </span>
          What the provider needs
        </button>
        <SetupGuideLink />
      </div>
      {open && (
        <ul
          id={listId}
          className="mt-1 list-disc space-y-0.5 pl-5 text-xs text-ink-secondary"
        >
          {PROVIDER_NEEDS[kind].map((need) => (
            <li key={need}>{need}</li>
          ))}
        </ul>
      )}
    </div>
  );
}
