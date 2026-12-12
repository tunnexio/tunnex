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
 */
export function ProviderNeeds({ kind }: { kind: ProviderNeedsKey }) {
  return (
    <div
      className="rounded-md border border-line px-3 py-2"
      data-testid={`provider-needs-${kind}`}
    >
      <div className="flex items-center justify-between gap-3">
        <p className="text-xs font-medium text-ink-body">What the provider needs</p>
        <SetupGuideLink />
      </div>
      <ul className="mt-1 list-disc space-y-0.5 pl-5 text-xs text-ink-secondary">
        {PROVIDER_NEEDS[kind].map((need) => (
          <li key={need}>{need}</li>
        ))}
      </ul>
    </div>
  );
}
