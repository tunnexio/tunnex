import { useEffect, useRef, useState, type FormEvent } from "react";
import { Button, Field, Input } from "./ui";
import { IdpGroupMapForm } from "./IdpGroupMapForm";
import { groupSearchNote } from "../lib/idpsyncview";

export type DirectoryGroup = { id: string; name: string; mapped: boolean };
export type DirectoryGroupSearch = (
  query: string,
) => Promise<{ ok: true; groups: DirectoryGroup[] } | { ok: false; message: string }>;

/** The server has no throttle on the search, so a request is made for a pause in typing, not per key. */
const SEARCH_DELAY_MS = 300;

/**
 * SSO-UX-1 D10: a directory group is chosen from the directory.
 *
 * A search field over the directory's groups (the first hundred when it opens, then by the start of the
 * name). Choosing a group fills its ID and proposes the directory's name as the Tunnex group name. A
 * group that is already mapped is marked and cannot be chosen. "Enter an ID instead" is always there and
 * switches to the typed-ID form, for a directory that cannot be listed.
 *
 * ⚠ THE RESULTS ARE PLAIN BUTTONS IN A LIST, not a combobox. `EntityPicker` is the console's combobox,
 * and it filters a list it is handed; this list is fetched per query, stays open in the dialog, and
 * carries sentences under it. A button is reached with Tab and chosen with Enter or Space with no key
 * handling of ours, and `aria-pressed` says which one is chosen.
 */
export function IdpGroupPicker({
  provider,
  directoryLabel,
  disabled,
  mapping,
  reloadToken = 0,
  search,
  onMap,
}: {
  provider: string;
  /** The directory as a person names it: "Microsoft Entra". */
  directoryLabel: string;
  disabled: boolean;
  mapping: boolean;
  /**
   * Changed by the caller whenever what the list shows may no longer be true: a credential was saved,
   * a group was mapped, a group was un-mapped. The picker then starts again: no query, no chosen
   * group, no name, and the first page read afresh.
   */
  reloadToken?: number;
  search: DirectoryGroupSearch;
  /** Does the request, and answers whether the group was mapped. */
  onMap: (idpGroupId: string, name: string) => Promise<boolean>;
}) {
  const [manual, setManual] = useState(false);
  const [query, setQuery] = useState("");
  const [groups, setGroups] = useState<DirectoryGroup[] | null>(null);
  const [failure, setFailure] = useState("");
  const [loading, setLoading] = useState(false);
  const [chosen, setChosen] = useState<DirectoryGroup | null>(null);
  const [name, setName] = useState("");
  // The query the list on screen answers; the note under it must not quote a newer, unanswered one.
  const [answered, setAnswered] = useState("");
  // Only the newest request may write: an earlier answer that arrives late is dropped.
  const latest = useRef(0);
  const first = useRef(true);
  const alive = useRef(true);
  const searchRef = useRef(search);
  searchRef.current = search;
  useEffect(() => {
    alive.current = true;
    return () => {
      alive.current = false;
    };
  }, []);

  async function run(q: string) {
    const attempt = ++latest.current;
    setLoading(true);
    let result: Awaited<ReturnType<DirectoryGroupSearch>>;
    try {
      result = await searchRef.current(q);
    } catch {
      result = { ok: false, message: "" };
    }
    if (!alive.current || attempt !== latest.current) return;
    setLoading(false);
    setAnswered(q);
    if (result.ok) {
      setGroups(result.groups);
      setFailure("");
    } else {
      setGroups(null);
      setFailure(result.message);
    }
  }

  useEffect(() => {
    if (manual) return;
    const q = query.trim();
    // The first list is read as soon as the form opens; after that, once typing pauses.
    if (first.current) {
      first.current = false;
      void run(q);
      return;
    }
    const timer = window.setTimeout(() => void run(q), SEARCH_DELAY_MS);
    return () => window.clearTimeout(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [query, manual]);

  const seenToken = useRef(reloadToken);
  useEffect(() => {
    if (seenToken.current === reloadToken) return;
    seenToken.current = reloadToken;
    setChosen(null);
    setName("");
    if (manual) return; // the list is read when the directory is chosen from again
    if (query !== "") {
      // Clearing the query runs the search effect; it reads at once instead of waiting for a pause.
      first.current = true;
      setQuery("");
    } else void run("");
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [reloadToken]);

  function choose(group: DirectoryGroup) {
    setChosen(group);
    setName(group.name);
  }

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!chosen) return;
    // An accepted mapping changes `reloadToken`, which starts the picker again.
    await onMap(chosen.id, name.trim());
  }

  if (manual)
    return (
      <div>
        <IdpGroupMapForm
          provider={provider}
          disabled={disabled}
          mapping={mapping}
          onMap={onMap}
        />
        <button
          type="button"
          className="mt-2 text-xs font-medium text-accent-400 hover:underline"
          onClick={() => {
            first.current = true;
            setManual(false);
          }}
        >
          Choose from the directory
        </button>
      </div>
    );

  const note = groups && !loading ? groupSearchNote(answered, groups.length) : "";

  return (
    <form
      onSubmit={submit}
      className="mt-3 space-y-2"
      data-testid={`idp-group-picker-${provider}`}
    >
      <Field label={`Find a group in ${directoryLabel}`}>
        <Input
          type="search"
          autoComplete="off"
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          placeholder="Start of the group name"
        />
      </Field>
      {loading && groups === null && !failure && (
        <p role="status" className="text-xs text-slate-500">
          Loading groups…
        </p>
      )}
      {failure && (
        <p
          role="alert"
          className="text-xs text-danger"
          data-testid={`idp-group-search-error-${provider}`}
        >
          {failure}
        </p>
      )}
      {groups && groups.length > 0 && (
        <ul
          aria-label={`Groups in ${directoryLabel}`}
          aria-busy={loading}
          data-testid={`idp-group-results-${provider}`}
          className="max-h-56 space-y-0.5 overflow-y-auto rounded-md border border-line p-1"
        >
          {groups.map((group) => {
            const on = chosen?.id === group.id;
            return (
              <li key={group.id}>
                <button
                  type="button"
                  aria-pressed={on}
                  disabled={disabled || group.mapped}
                  onClick={() => choose(group)}
                  className={`flex w-full flex-wrap items-baseline justify-between gap-x-3 rounded px-2 py-1.5 text-left text-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-white/40 disabled:cursor-not-allowed disabled:opacity-60 ${
                    on
                      ? "bg-white/[0.08] text-ink-heading"
                      : "text-ink-body hover:bg-white/[0.04]"
                  }`}
                >
                  <span className="min-w-0">
                    <span className="block">{group.name}</span>
                    <span className="block break-all text-xs text-ink-tertiary">
                      {group.id}
                    </span>
                  </span>
                  {group.mapped && (
                    <span className="text-xs text-ink-secondary">Already mapped</span>
                  )}
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {note && (
        <p role="status" className="text-xs text-slate-500">
          {note}
        </p>
      )}
      {chosen && (
        <p className="break-all text-xs text-slate-500">
          Directory group ID: {chosen.id}
        </p>
      )}
      <Field label="Tunnex group name">
        <Input
          value={name}
          onChange={(e) => setName(e.target.value)}
          autoComplete="off"
          required
          disabled={disabled || !chosen}
        />
      </Field>
      <div className="flex flex-wrap items-center gap-3">
        <Button type="submit" disabled={mapping || disabled || !chosen}>
          {mapping ? "Mapping…" : "Map group"}
        </Button>
        <button
          type="button"
          className="text-xs font-medium text-accent-400 hover:underline"
          onClick={() => setManual(true)}
        >
          Enter an ID instead
        </button>
      </div>
    </form>
  );
}
