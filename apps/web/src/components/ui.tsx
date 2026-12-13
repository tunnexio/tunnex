import * as Dialog from "@radix-ui/react-dialog";
import { cn } from "../lib/utils";
import { Button as ShadcnButton } from "./ui/button";
import { DateTimeInput } from "./DateTimeInput";
import { Icon } from "./Icon";
import "../refresh-button.css";
import {
  cloneElement,
  Fragment,
  isValidElement,
  useEffect,
  useId,
  useMemo,
  useRef,
  useState,
} from "react";
import type {
  ButtonHTMLAttributes,
  ChangeEvent,
  InputHTMLAttributes,
  ReactElement,
  ReactNode,
  SelectHTMLAttributes,
} from "react";

// A small, deliberate set of primitives — enough to compose the app's pages
// consistently without a heavyweight component library. Colors come only from the
// theme tokens (accent/ink/slate), so a palette swap restyles everything.

/**
 * Product-wide structural card material.
 *
 * Organization Settings established the clearest hierarchy in the product: a dense, nearly opaque neutral
 * surface with a quiet boundary. Structural cards now share that material instead of alternating between
 * translucent glass, gradients, and one-off dark fills. Inputs, menus, modals, and semantic alerts retain
 * their own surfaces because they communicate different interaction or state.
 */
export const CARD_SURFACE =
  "tnx-card-surface";

// Compatibility alias for existing dashboard composition imports. New structural surfaces should use
// CARD_SURFACE so the material's purpose stays explicit.
export const GLASS = CARD_SURFACE;

export function Button({
  variant = "primary",
  size = "default",
  className = "",
  ...props
}: ButtonHTMLAttributes<HTMLButtonElement> & {
  variant?: "primary" | "ghost" | "danger" | "enforce";
  /**
   * `sm` for a button that lives INSIDE A TABLE ROW.
   *
   * ⛔ A REAL PROP RATHER THAN AN OVERRIDE CLASS, and the reason is Tailwind: `px-4 py-2` is baked into `base`,
   * so a caller passing `px-2.5 py-1` gets whichever rule the generated stylesheet happens to order last —
   * which is not the attribute order, so the "fix" works or does not depending on the build. Swapping the
   * classes here means one of them exists, not both.
   *
   * THE DEFECT IT FIXES: a default button is ~36px tall against a ~20px row line, so at `align-top` its label
   * sat visibly BELOW the row's own text and the action stopped reading as part of that row.
   */
  size?: "default" | "sm";
}) {
  const mappedVariant = { primary: "default", ghost: "outline", danger: "ghost", enforce: "default" } as const;
  return <ShadcnButton variant={mappedVariant[variant]} size={size}
    className={variant === "danger" ? `text-danger hover:text-danger ${className}` : className}
    {...props} />;
}

/** The compact, named refresh action shared by inventories and detail screens. */
export function RefreshButton({
  label = "Refresh",
  className = "",
  ...props
}: Omit<ButtonHTMLAttributes<HTMLButtonElement>, "children"> & { label?: string }) {
  return <ShadcnButton type="button" {...props} variant="outline" size="sm"
    aria-label={props["aria-label"] ?? label} title={props.title ?? label}
    className={cn("tnx-refresh-button", className)}>
    <Icon name="refresh-cw" size={16} />
    <span className="sr-only">{label}</span>
  </ShadcnButton>;
}

export function Card({
  className = "",
  variant = "glass",
  children,
}: {
  className?: string;
  variant?: "glass" | "plain";
  children: ReactNode;
}) {
  return (
    <div className={`${variant === "glass" ? `${GLASS} p-4` : ""} ${className}`}>
      {children}
    </div>
  );
}

export function Field({
  label,
  children,
  help,
}: {
  label: string;
  help?: ReactNode;
  children: ReactNode;
}) {
  // Explicit id/htmlFor association (not just implicit wrapping) so the label
  // stays linked to the control even once helper/error text is added, and the
  // accessible name is exactly the label — not the concatenated subtree text.
  const id = useId();
  const control = isValidElement(children)
    ? cloneElement(children as ReactElement<{ id?: string }>, { id })
    : children;
  return (
    <div className="block">
      {help ? <div className="flex items-center gap-1"><label htmlFor={id} className="block text-sm text-slate-300">{label}</label>{help}</div> : <label htmlFor={id} className="block text-sm text-slate-300">{label}</label>}
      <span className="mt-1 block">{control}</span>
    </div>
  );
}

const INPUT_CLASS =
  "min-h-9 w-full rounded-md border border-line bg-transparent px-3 py-2 text-sm text-ink-heading shadow-sm placeholder:text-ink-secondary disabled:cursor-not-allowed disabled:opacity-50";

export function Input({
  className = "",
  ...props
}: InputHTMLAttributes<HTMLInputElement>) {
  if (props.type === "datetime-local" || props.type === "date") return <DateTimeInput {...props} className={className} />;
  return (
    <input
      className={cn(INPUT_CLASS, className)}
      {...props}
    />
  );
}

/**
 * How long after the browser's own event the change it announces may arrive. The two are dispatched
 * in the same task, so this only has to outlast a slow frame; it is short so that an event that
 * changed nothing (Backspace in an empty field) authorises nothing later.
 */
const SECRET_INTENT_MS = 400;

/**
 * The kinds of `beforeinput` that are a person putting something in or taking something out. A fill is
 * not among them: Firefox announces one as `insertReplacementText`, and some send no kind at all.
 */
const SECRET_INPUT_TYPES = new Set([
  "insertText",
  "insertCompositionText",
  "insertFromComposition",
  "insertFromPaste",
  "insertFromDrop",
  "insertLineBreak",
  "historyUndo",
  "historyRedo",
]);

/**
 * Whether the BROWSER produced an event, as opposed to a script or an extension dispatching one.
 *
 * ⚠ A SEAM FOR TESTS ONLY, and deliberately not a prop: jsdom cannot produce a trusted event, so a
 * test replaces this function for one gesture (test/support/secret.ts). Nothing in the product
 * assigns to it, and no caller of SecretInput can reach it through the component.
 */
export const secretInputTrust = {
  isTrusted: (event: Event): boolean => event.isTrusted === true,
};

/** `next` is `previous` with characters taken out and nothing put in. */
function onlyDeleted(next: string, previous: string): boolean {
  if (next.length >= previous.length) return false;
  let at = 0;
  for (const ch of previous) if (at < next.length && next[at] === ch) at++;
  return at === next.length;
}

/**
 * A field for a secret that is not a sign-in password: an OAuth client secret, a directory credential
 * (SSO-UX-1 D3).
 *
 * ⛔ IT IS A PASSWORD FIELD, AND IT ACCEPTS ONLY WHAT THE PERSON PUT THERE.
 *
 * The defect was a browser filling a directory client secret with 40 characters nobody typed. A text
 * field masked by CSS would stop the offer and give up everything a password field protects: no copy,
 * cut or drag of the value, nothing read out by a screen reader, the operating system's secure input,
 * no keyboard learning, and masking that does not depend on a stylesheet loading. So it stays
 * `type="password"`, and the fill is refused where it arrives.
 *
 * THE RULE. A change is accepted only when the browser itself announced, a moment before and on this
 * field, that the person is putting something in:
 *
 *   · a `beforeinput` whose kind is typing, composition, paste, drop, undo or redo, or a deletion;
 *   · a `paste` or a `drop`;
 *   · a composition, from its start to its end.
 *
 * Each of these counts only when the event is TRUSTED (`isTrusted`): produced by the browser, not
 * dispatched by a script. Key events do not count at all. Chrome's own autofill dispatches an
 * untrusted `keydown` before it sets the value, and extensions simulate keys; and a key says nothing
 * about what changes the value. One announcement authorises exactly the next change, is dropped when
 * the key comes up, and expires within a moment.
 *
 * A change with no such announcement was made by a browser or an extension. The field is emptied,
 * also of anything typed before it, and the caller's `onChange` is never given that value. Taking
 * characters out is always accepted. A value the caller sets (clearing after a save) is not a change
 * event and is not judged. A value written into the field with no event at all is removed when the
 * field is focused and when it is left, so the field never shows dots over a value the form does not
 * hold.
 *
 * Its `name` ends in a value made when it is mounted, so form history has no name to key on. It is
 * not made read-only until focus: that needed `aria-readonly="false"` over a read-only field, two
 * statements that contradict each other, and a fill before focus is refused by the rule anyway.
 * The fixed attributes come after the caller's props, so no caller can undo them.
 */
export function SecretInput({
  className = "",
  unstyled = false,
  name = "secret",
  value,
  onChange,
  onFocus,
  onBlur,
  ...props
}: Omit<InputHTMLAttributes<HTMLInputElement>, "type" | "autoComplete"> & {
  /** For a form with its own stylesheet (the connection wizard): no field classes are added. */
  unstyled?: boolean;
}) {
  // Not `useId`: that is the same on every load of the same page, which is what form history keys on.
  const [suffix] = useState(() => Math.random().toString(36).slice(2, 10));
  const field = useRef<HTMLInputElement>(null);
  const intentAt = useRef<number | null>(null);
  const composing = useRef(false);
  // What the field holds as far as the form knows: the last accepted value.
  const held = useRef(typeof value === "string" ? value : "");
  if (typeof value === "string") held.current = value;

  // Native listeners, because the rule rests on `isTrusted` and on the browser's own `beforeinput`
  // (React's `onBeforeInput` is a different event, made from key presses).
  useEffect(() => {
    const el = field.current;
    if (!el) return;
    const mark = () => {
      intentAt.current = Date.now();
    };
    const trusted = (event: Event) => secretInputTrust.isTrusted(event);
    const beforeInput = (event: Event) => {
      const kind = (event as InputEvent).inputType ?? "";
      if (trusted(event) && (SECRET_INPUT_TYPES.has(kind) || kind.startsWith("delete"))) mark();
    };
    const pasteOrDrop = (event: Event) => {
      if (trusted(event)) mark();
    };
    const compositionStart = (event: Event) => {
      if (trusted(event)) composing.current = true;
    };
    const compositionEnd = (event: Event) => {
      if (!trusted(event) || !composing.current) return;
      composing.current = false;
      mark(); // some browsers send the composed text after the composition has ended
    };
    // The key is up: whatever it announced has happened or will not. Clearing needs no trust.
    const keyUp = () => {
      intentAt.current = null;
    };
    el.addEventListener("beforeinput", beforeInput);
    el.addEventListener("paste", pasteOrDrop);
    el.addEventListener("drop", pasteOrDrop);
    el.addEventListener("compositionstart", compositionStart);
    el.addEventListener("compositionend", compositionEnd);
    el.addEventListener("keyup", keyUp);
    return () => {
      el.removeEventListener("beforeinput", beforeInput);
      el.removeEventListener("paste", pasteOrDrop);
      el.removeEventListener("drop", pasteOrDrop);
      el.removeEventListener("compositionstart", compositionStart);
      el.removeEventListener("compositionend", compositionEnd);
      el.removeEventListener("keyup", keyUp);
    };
  }, []);

  /** Empties the field after a fill. The caller hears of the empty field, never of the value. */
  function refuse(e: { target: HTMLInputElement }) {
    const had = held.current;
    held.current = "";
    e.target.value = "";
    if (had !== "") onChange?.(e as ChangeEvent<HTMLInputElement>);
  }

  function change(e: ChangeEvent<HTMLInputElement>) {
    const next = e.target.value;
    const marked =
      intentAt.current !== null && Date.now() - intentAt.current <= SECRET_INTENT_MS;
    intentAt.current = null; // one announcement, one change
    if (next === "" || composing.current || marked || onlyDeleted(next, held.current)) {
      held.current = next;
      onChange?.(e);
      return;
    }
    // A fill. After one, nobody can say which characters are the person's, so nothing is kept.
    refuse(e);
  }

  /** A value written with no event at all: the field must not show what the form does not hold. */
  function reconcile(e: { target: HTMLInputElement }) {
    if (!composing.current && e.target.value !== held.current) refuse(e);
  }

  return (
    <input
      {...props}
      ref={field}
      className={cn(unstyled ? "" : INPUT_CLASS, className)}
      value={value}
      name={`${name}-${suffix}`}
      type="password"
      autoComplete="new-password"
      autoCapitalize="off"
      autoCorrect="off"
      spellCheck={false}
      data-1p-ignore=""
      data-lpignore="true"
      data-bwignore=""
      data-form-type="other"
      data-secret-input=""
      onFocus={(e) => {
        reconcile(e);
        onFocus?.(e);
      }}
      onBlur={(e) => {
        reconcile(e);
        onBlur?.(e);
      }}
      onChange={change}
    />
  );
}

/** StatusDot: a small colored dot for online/offline/neutral state (semantic
 * tokens, deliberately not the brand accent). */
export function StatusDot({ tone }: { tone: "on" | "off" | "warn" }) {
  const cls = { on: "bg-ok", off: "bg-slate-600", warn: "bg-warn" }[tone];
  return <span className={`inline-block h-1.5 w-1.5 rounded-full ${cls}`} />;
}

export function ErrorText({ children }: { children: ReactNode }) {
  return children ? (
    <p role="alert" className="text-xs text-danger">
      {children}
    </p>
  ) : null;
}

// Select: themed <select>, promoted from the raw <select>+selectCls that pages rolled
// inline (S7.4a). Same border/bg/focus tokens as Input so the two read as one family.
export function Select({
  className = "",
  width = "full",
  children,
  ...props
}: SelectHTMLAttributes<HTMLSelectElement> & {
  children: ReactNode;
  /**
   * `auto` for a control that should be as wide as its options, not as wide as its container.
   *
   * ⛔ A REAL PROP, NOT AN OVERRIDE CLASS — the same Tailwind trap `Button.size` documents, and it had
   * already bitten here. `w-full` is baked into the base, so a caller passing `className="w-32"` gets
   * whichever rule the generated stylesheet happens to order LAST, which is not attribute order. The two
   * posture selects were written `w-32` and rendered full width: an Off/Warn/Require control stretched
   * across two thirds of a card, which reads as a text field, not a choice of three.
   *
   * Swapping the class means only one of them exists.
   */
  width?: "full" | "auto";
}) {
  return (
    <select
      className={cn("min-h-9 rounded-md border border-line bg-surface px-3 py-2 text-sm text-ink-heading shadow-sm disabled:opacity-50", width === "auto" ? "w-auto min-w-[9rem]" : "w-full", className)}
      {...props}
    >
      {children}
    </select>
  );
}

// Modal: the one generic overlay+dismiss shell (S7.4a), extracted from the
// OneTimeSecretModal structure but content-agnostic — reused for every create/edit
// form and the two confirm dialogs. Deliberately NOT a live "switch": consequential,
// confirm-gated actions must not wear switch clothing. Esc + backdrop-click dismiss;
// `danger` tints the title for the strong (zero-rules lockout) gate.
export function Modal({
  title,
  danger = false,
  onDismiss,
  children,
  actions,
  error,
  footerNote,
  size = "default",
  showClose = false,
  placement = "center",
  returnFocusTo,
}: {
  title: string;
  /**
   * Why the last action in this dialog failed. Shown above the buttons, outside the scrolling body, so
   * it is on screen where the person just pressed (SSO-UX-1 D7).
   */
  error?: ReactNode;
  /**
   * One or two short lines about the buttons (why one is disabled, advice before pressing one), above
   * them and outside the scrolling body, so they are read where the buttons are.
   */
  footerNote?: ReactNode;
  /** Explicit opener for dialogs opened after an asynchronous, disabled trigger. */
  returnFocusTo?: HTMLElement | null;
  danger?: boolean;
  onDismiss: () => void;
  children: ReactNode;
  actions?: ReactNode;
  showClose?: boolean;
  placement?: "center" | "right";
  /**
   * `wide` for a dialog whose content is a pair of searchable pickers rather than a sentence and a button.
   *
   * ⚠ A PROP RATHER THAN AN OVERRIDE CLASS, for the same Tailwind reason `Button.size` is one: `max-w-md` is
   * baked into the shell, so a caller passing `max-w-2xl` gets whichever rule the generated stylesheet
   * happens to order last — which is not attribute order, so the "fix" works or does not depending on the
   * build.
   */
  size?: "default" | "wide" | "workspace" | "enrollment";
}) {
  const opener = useRef<HTMLElement | null>(returnFocusTo ?? (document.activeElement instanceof HTMLElement ? document.activeElement : null));
  return <Dialog.Root open onOpenChange={(open) => { if (!open) onDismiss(); }}>
    <Dialog.Portal>
      <Dialog.Overlay className="tnx-modal-overlay fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-3 sm:p-4" data-placement={placement} onClick={(event) => { if (event.target === event.currentTarget) onDismiss(); }}>
        <Dialog.Content aria-describedby={undefined}
          // Let child pickers consume Escape before the dialog handles the bubbling event.
          onEscapeKeyDown={(event) => event.preventDefault()}
          onKeyDown={(event) => { if (event.key === "Escape") { event.preventDefault(); onDismiss(); } }}
          onCloseAutoFocus={(event) => { event.preventDefault(); if (opener.current?.isConnected) opener.current.focus(); }}
          className={cn("tnx-modal-panel flex max-h-[calc(100dvh-2rem)] w-full flex-col overflow-hidden rounded-lg border border-line bg-surface p-6 shadow-lg focus:outline-none", size === "workspace" ? "max-w-4xl" : size === "wide" ? "max-w-2xl" : size === "enrollment" ? "max-w-xl" : "max-w-md")}>
          <div className="flex shrink-0 items-center justify-between gap-3">
            <Dialog.Title className={cn("text-lg font-semibold tracking-tight", danger ? "text-danger" : "text-ink-heading")}>{title}</Dialog.Title>
            {showClose && <Dialog.Close aria-label={`Close ${title}`} className="grid h-8 w-8 place-items-center rounded-md text-ink-secondary hover:bg-surface-inset focus-visible:ring-2 focus-visible:ring-focus">×</Dialog.Close>}
          </div>
          <div className="tnx-modal-body mt-4 min-h-0 overflow-y-auto text-sm text-ink-body">{children}</div>
          {error ? <div className="tnx-modal-error mt-4 shrink-0"><ErrorText>{error}</ErrorText></div> : null}
          {footerNote ? <div className="tnx-modal-footer-note mt-4 shrink-0 text-xs text-ink-secondary">{footerNote}</div> : null}
          {actions && <div className={cn("tnx-modal-actions flex shrink-0 flex-wrap items-center justify-end gap-2", footerNote ? "mt-2" : "mt-6")}>{actions}</div>}
        </Dialog.Content>
      </Dialog.Overlay>
    </Dialog.Portal>
  </Dialog.Root>;
}

// ── S14.3 SLICE A — STRUCTURAL PRIMITIVES, SEMANTIC BY CONSTRUCTION ─────────────────────────────────────────
//
// ⚠ THE MEASUREMENT THAT MADE THIS A DEFECT RATHER THAN A POLISH ITEM: this app contained ZERO `<table>`
// elements. Thirty-seven `.map()` calls rendered `<div>` rows.
//
// The cost was not cosmetic and it was not confined to the UI. Query rule 1 says query by ROLE — and
// `role="table"` / `row` / `cell` DID NOT EXIST ANYWHERE TO QUERY, so every wiring test in the component tier
// worked around the gap by MATCHING TEXT. Text matching is the most brittle query there is and the first thing
// a redesign breaks. A missing semantic primitive degrades the UI once and the TESTS OF THAT UI a second time,
// and the second cost is invisible from either side: the tests look like they work, the components look like
// they render (docs/laws.md).
//
// So these primitives ship WITH their consumers converted and the tier's assertions re-pointed at roles. A
// primitive that ships while its consumers keep the workaround has only half landed.

/** A named region. `aria-labelledby` is the point: an unnamed region cannot be found by role + name. */
export function Panel({
  title,
  actions,
  className = "",
  children,
}: {
  title: string;
  actions?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    // README: card padding 16, internal gap 10, title 600 13.5px. `flex-col` with the body in a `flex-1`
    // wrapper keeps every panel in a row the same height WITHOUT centring its content — the row stretches,
    // the content stays top-aligned. Centred content in a stretched panel is what makes a bento look
    // "overlapped": each panel floats its text at a different vertical position.
    <section
      aria-labelledby={id}
      className={`${GLASS} flex flex-col gap-2.5 p-4 ${className}`}
    >
      <div className="flex items-center justify-between gap-2">
        <h2 id={id} className="text-title font-semibold text-ink-heading">
          {title}
        </h2>
        {actions}
      </div>
      <div className="flex-1">{children}</div>
    </section>
  );
}

/**
 * A titled group that IS page structure, rather than a pane sitting on it.
 *
 * ⛔ DELIBERATELY NOT `GLASS`. `Panel` is a surface — a thing floating on the page. A settings group is
 * the page's own skeleton, and giving it a border + shadow + blur says "object" about what is really an
 * outline. Eleven bordered boxes down one column is eleven times the chrome and zero times the meaning.
 *
 * ⚠ AND IT MUST NOT BECOME A `variant` ON `Panel`/`GLASS`. `Card` once gained `backdrop-filter` and thereby
 * became the containing block for `position: fixed`, silently clipping five modals across four screens
 * (docs/laws.md). A `Section` that never touches the glass recipe cannot repeat that class of bug.
 *
 * Accessibility is `Panel`'s, verbatim: a real `<section>` named by its own heading.
 */
export function Section({
  title,
  description,
  actions,
  className = "",
  children,
}: {
  title: string;
  /** One line on what this group is for. Capped to a readable measure, never the full page width. */
  description?: string;
  actions?: ReactNode;
  className?: string;
  children: ReactNode;
}) {
  const id = useId();
  return (
    <section aria-labelledby={id} className={`flex flex-col gap-1.5 ${className}`}>
      <div className="flex items-start justify-between gap-3">
        <div className="min-w-0">
          {/* ⛔ A GROUP HEADING MUST OUTRANK WHAT IT CONTAINS. At `text-title` (13.5px) this sat BELOW the
              `text-sm` titles of the cards inside it — the section read as a caption on its own contents.
              15px is the smallest step that reads as the parent; the scale has no token between `title`
              13.5 and `stat` 26, which is the same gap PageHeader documents. */}
          <h2
            id={id}
            className="text-[15px] font-semibold leading-tight text-ink-heading"
          >
            {title}
          </h2>
          {description && (
            <p className="mt-0.5 max-w-prose text-cell text-ink-tertiary">
              {description}
            </p>
          )}
        </div>
        {actions}
      </div>
      {/* Hairlines BETWEEN rows, no rule around them: the group is bounded by its heading and its
          whitespace, which is what a reader already uses to find it. */}
      <div className="divide-y divide-line-row">{children}</div>
    </section>
  );
}

/**
 * One setting: what it is on the left, the control that changes it on the right.
 *
 * ⛔ THIS IS THE PRIMITIVE WHOSE ABSENCE CAUSED THE SETTINGS PAGE. With only `Card` available every single
 * setting became a card, ~15 cards then needed a packing strategy, and three were tried in turn — fixed
 * `grid-cols-3` (too wide), auto-fill grid (holes under short cards), multi-column masonry (column-major
 * reading order, and no full-width child possible). All three accept the premise that these are cards of
 * varying height. They are ROWS of uniform height: stacked in one column there is nothing to pack.
 */
export function SettingRow({
  label,
  description,
  detail,
  error,
  className = "",
  "data-testid": testId,
  children,
}: {
  label: string;
  description?: string;
  /** Facts about what is set, under the description: which application, which tenant. */
  detail?: ReactNode;
  /**
   * Failure from the last attempt to change this setting, rendered under the control.
   *
   * ⚠ A SLOT RATHER THAN THE CALLER WRAPPING ITS OWN DIV, and that is not tidiness. Label-lending clones
   * the DIRECT child; a caller who wraps its control to sit an error beside it gets the label attached to
   * the WRAPPER, and the switch renders with no accessible name at all. Every one of the first three
   * conversions hit exactly that, and it is invisible on screen — the row still reads correctly to a
   * sighted user while announcing nothing to a screen reader.
   */
  error?: string | null;
  className?: string;
  /** Test seam for callers whose suites already address the setting by id. */
  "data-testid"?: string;
  /** The control. Unnamed controls borrow the row label; named actions use it as a description. */
  children: ReactNode;
}) {
  const labelId = useId();
  // A state control such as a switch has no useful visible name of its own, so it borrows the row label.
  // An action is different: replacing "Review manual prune" with "Run pruning now" violates label-in-name
  // and makes speech control need words that are not on screen. Keep the action's visible name and associate
  // the row label as its accessible description instead.
  let control = children;
  if (isValidElement(children)) {
    const props = children.props as {
      children?: ReactNode;
      href?: unknown;
      to?: unknown;
      onClick?: unknown;
      "aria-label"?: string;
      "aria-labelledby"?: string;
      "aria-describedby"?: string;
    };
    const isNamedAction =
      props.children != null &&
      (children.type === Button ||
        children.type === "button" ||
        children.type === "a" ||
        "href" in props ||
        "to" in props ||
        "onClick" in props);

    if (isNamedAction) {
      control = cloneElement(
        children as ReactElement<{ "aria-describedby"?: string }>,
        {
          "aria-describedby": [props["aria-describedby"], labelId]
            .filter(Boolean)
            .join(" "),
        },
      );
    } else if (!props["aria-label"] && !props["aria-labelledby"]) {
      control = cloneElement(
        children as ReactElement<{ "aria-labelledby"?: string }>,
        { "aria-labelledby": labelId },
      );
    }
  }
  return (
    // `basis` + `flex-wrap` so a narrow column drops the control under the text instead of crushing both.
    <div
      data-testid={testId}
      className={`tnx-setting-row flex flex-wrap items-start justify-between gap-x-6 gap-y-2 py-3 ${className}`}
    >
      <div className="min-w-0 flex-1 basis-[20rem]">
        <p id={labelId} className="text-cell font-medium text-ink-body">
          {label}
        </p>
        {description && (
          <p className="mt-1 max-w-prose text-cell text-ink-tertiary">
            {description}
          </p>
        )}
        {detail != null && detail !== false && (
          <div className="mt-1 max-w-prose break-all text-cell text-ink-secondary">
            {detail}
          </div>
        )}
      </div>
      <div className="flex shrink-0 flex-col items-end gap-1">
        <div className="flex items-center gap-2">{control}</div>
        <ErrorText>{error}</ErrorText>
      </div>
    </div>
  );
}

/**
 * The current value shown on the right of a settings row.
 *
 * ⛔ `live` USES THE `ok` COLOUR AND THAT IS A RESERVATION CALL, NOT A STYLE CHOICE. `RESERVATIONS.ok` reads
 * "LIVENESS ONLY — alive right now (online peer, healthy check)", and the tokens test scans every `text-ok`
 * use-site. "Connected" for a directory-sync link IS liveness. "On" for a setting is a CONFIGURATION fact,
 * which the reservation as written does not cover — the automated scan will not catch it, because it only
 * looks for success wording. Recorded here rather than quietly broadened: if `live` is ruled wrong for
 * configured-state, this is the one line that changes.
 *
 * `muted` is the default: a count, a tier, a name — facts with no health dimension at all.
 */
export function SettingValue({
  tone = "muted",
  children,
}: {
  tone?: "muted" | "live" | "warn" | "danger";
  children: ReactNode;
}) {
  const color =
    tone === "live"
      ? "text-ok"
      : tone === "warn"
        ? "text-warn"
        : tone === "danger"
          ? "text-danger"
          : "text-ink-secondary";
  return <span className={`text-cell ${color}`}>{children}</span>;
}

/**
 * A card holding one section's worth of settings rows.
 *
 * ⚠ THE CARD IS BACK, AND ITS MEANING IS THE OPPOSITE OF WHAT IT WAS. Before, a card wrapped ONE setting —
 * eleven borders for eleven rows, so the border said nothing. Here it wraps a GROUP, which is exactly what
 * a card is for: the boundary marks where "Authentication" ends and "Features" begins. `Section` remains
 * for chrome-less grouping; this is the framed variant the settings page uses.
 *
 * `id` is the scroll target the section rail links to.
 */
export function SettingGroup({
  id,
  title,
  tabpanel = false,
  className = "",
  children,
}: {
  id?: string;
  title: string;
  /**
   * Marks this group as the panel of a `tab` that controls it.
   *
   * ⚠ AN OPT-IN, BECAUSE A `tablist` WITHOUT `tabpanel`s IS A HALF-STATED PATTERN — a screen reader is told
   * these buttons control something and then finds nothing claiming to be controlled. It stays off for the
   * plain grouping use, where the role would be a lie.
   */
  tabpanel?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const headingId = useId();
  return (
    <section
      id={id}
      role={tabpanel ? "tabpanel" : undefined}
      // Named by its own heading rather than by its tab: the heading is the more specific label, and it is
      // the one a reader sees.
      aria-labelledby={headingId}
      className={`${CARD_SURFACE} tnx-setting-group p-6 scroll-mt-6 ${className}`}
    >
      <h2
        id={headingId}
        className="text-base font-semibold leading-tight text-white mb-3"
      >
        {title}
      </h2>
      {/* Hairlines between rows; the card's own border bounds the group. */}
      <div className="mt-1 divide-y divide-white/[0.06]">{children}</div>
    </section>
  );
}

/**
 * A setting whose value takes a FORM to change: the row states what it is now, and editing happens in a
 * dialog that closes on save.
 *
 * ⛔ COLLAPSED BY DEFAULT IS THE WHOLE POINT. A settings page that renders every form inline is a page where
 * the reader must skim past five text inputs they are not here to change in order to find the one they are.
 * The row shows the current value — which is what most visits come to read — and the form appears only when
 * asked for.
 *
 * `children` and `actions` are render props taking `close`, so a save can dismiss the dialog itself. The
 * caller keeps its own submit/error handling; this owns nothing but the open/closed state.
 */
export function SettingDialogRow({
  label,
  description,
  detail,
  value,
  actionLabel = "Edit",
  dialogTitle,
  dialogSize = "default",
  disabled = false,
  footerNote,
  error,
  "data-testid": testId,
  children,
  actions,
}: {
  /** `workspace` for a dialog that holds a table; the default width makes a five-column table scroll. */
  dialogSize?: "default" | "wide" | "workspace";
  label: string;
  description?: string;
  /** Facts about what is set, shown on the row under the description. */
  detail?: ReactNode;
  /** What the setting is set to right now, shown on the row. */
  value?: ReactNode;
  actionLabel?: string;
  /** Defaults to the row's label — the dialog should be named the thing it edits. */
  dialogTitle?: string;
  disabled?: boolean;
  /** Short lines about the dialog's buttons, shown above them (see `Modal`). */
  footerNote?: ReactNode;
  /**
   * Why the last change failed. While the dialog is open it is shown INSIDE the dialog, above its
   * buttons; the row behind the dialog is not where the administrator is looking (SSO-UX-1 D7). With the
   * dialog closed it is on the row, as before. A caller passes it here and does not render it again in
   * the dialog body.
   */
  error?: string | null;
  "data-testid"?: string;
  children: (close: () => void) => ReactNode;
  actions: (close: () => void) => ReactNode;
}) {
  const [open, setOpen] = useState(false);
  const close = () => setOpen(false);
  return (
    <SettingRow
      label={label}
      description={description}
      detail={detail}
      error={open ? null : error}
      data-testid={testId}
    >
      <div className="flex items-center gap-3">
        {value != null && (
          <span className="text-cell text-ink-secondary">{value}</span>
        )}
        <Button variant="ghost" disabled={disabled} onClick={() => setOpen(true)}>
          {actionLabel}
        </Button>
      </div>
      {open && (
        <Modal
          title={dialogTitle ?? label}
          size={dialogSize}
          onDismiss={close}
          actions={actions(close)}
          error={error}
          footerNote={footerNote}
        >
          {children(close)}
        </Modal>
      )}
    </SettingRow>
  );
}

/**
 * An on/off state the operator owns.
 *
 * ⛔ A SWITCH, NOT A BUTTON, AND NOT A CHECKBOX — because the product currently uses BOTH for the same
 * idea. SSO providers render `☑ Enabled`; OpenVPN and the agent toggles render a BUTTON reading "Enable
 * OpenVPN". A button promises an action is about to happen; a checkbox belongs to a form you submit.
 * These are neither: they are org-level opt-ins (unlock-then-opt-in, default OFF) that take effect on
 * flip. `role="switch"` is the one control that says exactly that, and there was none in the app.
 *
 * A `<button>` underneath, so Space and Enter both work and focus behaves, with no key handling of ours.
 */
export function Switch({
  checked,
  onChange,
  disabled = false,
  label,
  "aria-labelledby": ariaLabelledBy,
}: {
  checked: boolean;
  onChange: (next: boolean) => void;
  disabled?: boolean;
  /** Accessible name when the switch stands alone. Inside a `SettingRow` the row supplies it instead. */
  label?: string;
  "aria-labelledby"?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      // An EXPLICIT `label` wins over a borrowed one. `SettingRow` cannot see through this component's
      // props API — it looks for `aria-label`, finds a `label` it does not recognise, and lends its own
      // name over the top. Precedence is decided here, where both are visible, rather than by teaching
      // the row about every control's prop names.
      aria-label={label}
      aria-labelledby={label ? undefined : ariaLabelledBy}
      disabled={disabled}
      onClick={() => onChange(!checked)}
      className={`relative inline-flex h-5 w-9 shrink-0 items-center rounded-pill border transition-colors duration-fast focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-focus disabled:opacity-50 ${
        checked
          ? // ⚠ `ok` HERE IS THE SAME RESERVATION CALL AS SettingValue's `live`, for the same reason: at
            // switch size the mono accent is a light grey that reads as another shade of the off track,
            // so "on" was not legible without leaning on the health colour.
            "border-ok bg-ok"
          : "border-line bg-surface-inset"
      }`}
    >
      {/* The knob inverts against its track: dark on the light accent, light on the dark inset. One colour
          for both states leaves it invisible in one of them. */}
      <span
        aria-hidden
        className={`h-3.5 w-3.5 rounded-pill transition-transform duration-fast ${
          checked
            ? "translate-x-[18px] bg-ink-900"
            : "translate-x-[3px] bg-ink-tertiary"
        }`}
      />
    </button>
  );
}

/**
 * The page title block.
 *
 * ⛔ ONE DIALECT, REPLACING THREE. Pages hand-rolled this and drifted: the S14 pages use
 * `text-[22px] text-ink-heading`, the older ones `text-xl text-white`, and `Devices.tsx` an inline style
 * object with a hardcoded `#F5F5F5` and the font `Instrument Sans` — which is not in the token set at all.
 *
 * ⚠ `text-[22px]` IS RAW ON PURPOSE. The generated fontSize scale jumps `title` 13.5px → `stat` 26px with
 * nothing between, so every page title in the app is already an arbitrary value. Centralising it here makes
 * that one gap one decision instead of thirteen; adding a token is a tokens.ts change, not a page change.
 */
export function PageHeader({
  title,
  subtitle,
  actions,
  navigationTitle = false,
}: {
  title: string;
  subtitle?: ReactNode;
  actions?: ReactNode;
  /** The active navigation already names this section; retain its accessible heading and actions. */
  navigationTitle?: boolean;
}) {
  if (navigationTitle) return <div className={actions ? "tnx-navigation-header flex w-full min-w-0 flex-wrap justify-end gap-3" : "tnx-navigation-header tnx-navigation-header-empty sr-only"}>
    <h1 className="sr-only">{title}</h1>
    {actions && <div className="max-w-full shrink-0">{actions}</div>}
  </div>;
  return (
    <div className="flex w-full min-w-0 flex-wrap items-start justify-between gap-3">
      <div className="min-w-0">
        <h1 className="text-[22px] font-semibold leading-tight text-ink-heading">
          {title}
        </h1>
        {subtitle && (
          <p className="mt-1 text-cell text-ink-tertiary">{subtitle}</p>
        )}
      </div>
      {actions && <div className="max-w-full shrink-0">{actions}</div>}
    </div>
  );
}

/**
 * A status badge.
 *
 * ⛔ THE TEXT IS THE STATUS; THE COLOUR IS AN ACCELERANT. A badge that says its state only in colour is
 * unreadable to a colour-blind user, invisible to a screen reader, and unqueryable by the tier — three
 * failures with one cause. `tone` may never be the only carrier of meaning, which is why `children` is
 * required rather than optional.
 *
 * `ok` REMAINS LIVENESS-ONLY (S4.4 decision f). The reservation scan in tokens.test.ts reads these use-sites.
 */
export type BadgeTone = "ok" | "warn" | "danger" | "neutral" | "unknown";

export function Badge({
  tone = "neutral",
  children,
}: {
  tone?: BadgeTone;
  children: ReactNode;
}) {
  return (
    <span className="tnx-badge" data-tone={tone}>
      {children}
    </span>
  );
}

/**
 * The empty state.
 *
 * ⚠ EMPTY IS NOT THE SAME AS FAILED, and this component may only ever express the first. Twelve hand-written
 * "No X yet." strings existed before it; the risk in unifying them is that a FAILED load starts borrowing the
 * empty wording, which is the reassuring-empty defect the `loadOne` law exists to prevent. A failed load
 * renders `LoadRetry`, never this.
 */
export function EmptyState({
  children,
  action,
}: {
  children: ReactNode;
  action?: ReactNode;
}) {
  return (
    <div className="py-10">
      <p className="text-cell text-ink-tertiary">{children}</p>
      {action && <div className="mt-3">{action}</div>}
    </div>
  );
}

/**
 * The product-wide in-flight state. The moving pulse follows a short network
 * path instead of using an unrelated spinner, while reduced-motion users get
 * the same readable static mark. The label is always announced.
 */
export function Loading({
  label = "Loading…",
  size = "section",
}: {
  label?: string;
  size?: "inline" | "section" | "page";
}) {
  const layout =
    size === "inline"
      ? "inline-flex min-h-8 items-center gap-2 py-1"
      : size === "page"
        ? "flex min-h-[45vh] flex-col items-center justify-center gap-3 py-12"
        : "flex min-h-28 flex-col items-center justify-center gap-3 py-8";
  return (
    <div
      role="status"
      aria-live="polite"
      aria-atomic="true"
      className={layout}
    >
      <span
        aria-hidden="true"
        className={`tnx-loader-mark ${size === "inline" ? "tnx-loader-mark--inline" : ""}`}
      >
        <span className="tnx-loader-node tnx-loader-node--start" />
        <span className="tnx-loader-node tnx-loader-node--middle" />
        <span className="tnx-loader-node tnx-loader-node--end" />
      </span>
      <span className="text-cell font-medium text-ink-tertiary">{label}</span>
    </div>
  );
}

/** A non-tabular collection. `<ul>/<li>`, so it is a list to the accessibility tree — never a table pretending. */
export function List({
  label,
  children,
}: {
  label: string;
  children: ReactNode;
}) {
  return (
    <ul aria-label={label} className="divide-y divide-white/5">
      {children}
    </ul>
  );
}

export interface ListItemProps {
  children: ReactNode;
  "aria-label"?: string;
  className?: string;
}

export function ListItem({
  children,
  className,
  "aria-label": ariaLabel,
}: ListItemProps) {
  return (
    <li className={`py-3 ${className ?? ""}`.trim()} aria-label={ariaLabel}>
      {children}
    </li>
  );
}

export interface Column<T> {
  /** Stable key — React's key and the mutation-visible identity of the column. */
  key: string;
  /** The column's HEADER TEXT. Required: a `<th>` with no text is a cell the tier cannot name. */
  header: string;
  /**
   * `ctx` carries the row's expansion state and a toggle, so a cell can BE the disclosure control.
   *
   * ⚠ A SECOND ARGUMENT RATHER THAN A NEW COLUMN TYPE: the trigger belongs on whichever cell reads as the
   * way in — a member count, a name — not on a chevron in a column of its own that means nothing until you
   * click it.
   */
  cell: (row: T, ctx: { expanded: boolean; toggle: () => void }) => ReactNode;
  /** Numeric/right-aligned columns. Presentation only — never a reason to drop the header. */
  numeric?: boolean;
  /**
   * The row's value for this column AS TEXT — what sorting orders by and what the filter matches.
   *
   * ⛔ SEPARATE FROM `cell` ON PURPOSE, AND THE REASON IS THE ONE THAT MATTERS: `cell` returns a ReactNode.
   * Deriving a search key from rendered JSX means reaching into element trees, and anything a cell shows as
   * an icon, a badge or a coloured dot contributes NOTHING to it. A row would then be invisible to a search
   * for the very state its badge is announcing.
   *
   * ⚠ It may also carry text the cell does NOT display — an owner's email, an id — so a search finds rows by
   * facts the operator knows even when the column is showing something shorter.
   */
  sortValue?: (row: T) => string | number;
}

/**
 * ONE ACTION, DECLARED ONCE, APPLIED TO A SELECTION.
 *
 * ⛔ THE PROBLEM THIS REPLACES: every row carrying its own Edit / Disable / Delete. On a fifteen-row table
 * that is forty-five buttons, the same three verbs re-drawn fifteen times, and the row's actual CONTENT — who
 * may reach what — is squeezed into whatever space they leave. It also makes acting on five rows five separate
 * gestures with five separate confirmations.
 *
 * The verbs move to ONE bar. What makes that safe rather than merely tidier is `unavailable`.
 */
export interface RowAction<T> {
  key: string;
  label: string;
  /**
   * `single` — the verb only makes sense on exactly one row (Edit a rule; you cannot edit five at once).
   * `many` (default) — it applies across the selection.
   */
  arity?: "single" | "many";
  danger?: boolean;
  /**
   * ⛔ THE FIELD THAT MAKES A BULK VERB HONEST. Return a reason and this row cannot take this action.
   *
   * A selection is almost never uniform: five rules where one is GitOps-managed, or three devices where one
   * is already revoked. Without this, a bulk action has two bad options — silently skip the ineligible rows,
   * or silently attempt them. Both leave the operator believing they did something they did not do.
   *
   * > **THE SET AN ACTION APPLIES TO MUST BE STATED BEFORE IT RUNS, NOT DISCOVERED AFTERWARDS.** The bar
   * > says "3 of 5 selected" and names the reason for the other two.
   */
  unavailable?: (row: T) => string | null;
  /** Receives ONLY the eligible rows — the same set the bar counted out loud. */
  run: (rows: T[]) => void;
}

/**
 * The page numbers to render, with `null` marking an elided run.
 *
 * ⛔ ALWAYS FIRST AND LAST, ALWAYS THE CURRENT ONE AND ITS NEIGHBOURS. A pager that elides the last page
 * hides how much there is — and "how much is there" is the question a pager exists to answer. Kept as a pure
 * function so the windowing is testable without rendering a table.
 */
export function pageWindow(
  current: number,
  last: number,
): Array<number | null> {
  if (last <= 6) return Array.from({ length: last + 1 }, (_, i) => i);
  const keep = new Set([0, last, current, current - 1, current + 1]);
  const out: Array<number | null> = [];
  for (let i = 0; i <= last; i++) {
    if (keep.has(i)) out.push(i);
    else if (out[out.length - 1] !== null) out.push(null);
  }
  return out;
}

function PagerButton({
  label,
  disabled,
  onClick,
  children,
}: {
  label: string;
  disabled: boolean;
  onClick: () => void;
  children: ReactNode;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      disabled={disabled}
      onClick={onClick}
      className="min-h-8 min-w-8 rounded border border-white/10 px-1.5 py-0.5 text-slate-400 hover:bg-white/5 focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent-400 disabled:opacity-30 disabled:hover:bg-transparent"
    >
      {children}
    </button>
  );
}

/**
 * A real table.
 *
 * `<table>` + `<caption>` + `<thead>` + `<th scope="col">` + `<tbody>`, so the tier can ask for
 * `getByRole("table", { name })`, `getAllByRole("row")`, `getByRole("columnheader", { name })` — the queries
 * that were impossible in this app until now.
 *
 * THE CAPTION IS THE TABLE'S ACCESSIBLE NAME and it is REQUIRED. Two unnamed tables on one screen are two
 * `role="table"` matches with no way to tell them apart, which pushes the tier straight back to text matching.
 *
 * `caption` is visually hidden by default (`sr-only`) because the surrounding Panel usually shows the same
 * heading — hidden from sight, PRESENT in the accessibility tree. That is the correct direction of the
 * invisible-is-not-absent rule: absent to the eye, present to the machine, never the reverse.
 */
export function DataTable<T>({
  caption,
  columns,
  rows,
  rowKey,
  empty,
  failed,
  filterable,
  variant = "flat",
  defaultSortKey,
  pageSize: initialPageSize = 25,
  selectable,
  rowLabel,
  onSelectionChange,
  toolbar,
  bulkActions,
  rowActions,
  rowAttrs,
  expandable,
  selectionBar = "always",
}: {
  caption: string;
  columns: Array<Column<T>>;
  rows: T[];
  rowKey: (row: T) => string;
  /** What to render when there are GENUINELY zero rows. */
  empty: ReactNode;
  /**
   * ⛔ REQUIRED, AND REQUIRED ON PURPOSE — did the load that produced `rows` FAIL?
   *
   * An empty array means two different things and the difference is the whole point: "there are none" and
   * "we never found out". Rendering the second as the first is the REASSURING-EMPTY defect the `loadOne` law
   * exists to prevent, and on a roster or a rule list it is not a neutral emptiness — it is a claim about
   * who has access, made by a screen that never successfully read anything.
   *
   * THIS PROP IS NOT OPTIONAL BECAUSE A DEFAULT WOULD PICK THE DANGEROUS ANSWER SILENTLY. Every call site
   * must state which case it is in, and forgetting is a COMPILE ERROR rather than a review note — a guard
   * enforced by types beats one enforced by discipline (docs/laws.md).
   *
   * FOUND THE HARD WAY, IN THIS SLICE: converting Users to a table dropped the page's `&& !error` guard and
   * reintroduced exactly this defect — inside the slice whose own EmptyState comment warns against it. The
   * component tier caught it. That is the third time in this epic that a near miss landed inside the guard
   * written to prevent it, which is why this is a type and not a comment.
   *
   * When `failed` is true the table renders NOTHING: the page owns the retry affordance (LoadRetry), because
   * only the page knows what to retry.
   */
  failed: boolean;
  /**
   * Show the filter box. Defaults ON whenever any column carries `sortValue` — a table you cannot search is
   * the reason people reach for the browser's own find bar, which searches only what is on screen and
   * silently misses everything the page has not rendered.
   */
  filterable?: boolean;
  /**
   * Shared inventory presentation. `flat` is the product default so every
   * roster uses the same header, row and hover treatment; `default` remains
   * available only for deliberately legacy/demo surfaces.
   */
  variant?: "default" | "flat";
  /** Column key to sort by initially. Omit to keep the caller's order, which is often deliberate. */
  defaultSortKey?: string;
  /**
   * Rows per page. Defaults to 25.
   *
   * ⛔ PASS `0` TO DISABLE, AND THERE IS EXACTLY ONE REASON TO: THE PAGE ALREADY PAGES SERVER-SIDE. AuditLog
   * and AccessEvents fetch with a keyset cursor behind a "Load more" button. A client pager on top of that
   * puts TWO paging controls on one screen that disagree — "Load more" appends rows the operator cannot see
   * without also advancing a second pager, and the row count then describes neither the fetch nor the view.
   */
  pageSize?: number;
  /**
   * Add a leading checkbox column and the selection footer.
   *
   * ⛔ SELECTION IS THE MOST DANGEROUS THING A TABLE CAN OFFER, because the operator's next click is a BULK
   * action and the set it applies to is whatever this component says it is. Two ambiguities are resolved
   * explicitly rather than left to convention, and both are resolved the CONSERVATIVE way:
   *
   *  · **The header checkbox selects THIS PAGE, never the whole result set.** "Select all" meaning 500
   *    invisible rows is how a bulk revoke becomes an outage. Selecting everything is still possible — it is
   *    a separate, labelled control that states the number out loud.
   *  · **Selection SURVIVES paging and filtering, and the footer says when part of it is off-screen.** The
   *    alternative — silently dropping rows from the selection when they scroll out of view — makes the
   *    applied set differ from the counted set, which is worse than an honest warning.
   */
  selectable?: boolean;
  /**
   * A HUMAN name for the row, used as the checkbox's accessible name.
   *
   * ⛔ THE KEY IS NOT A NAME. `rowKey` is a uuid or a database id, so without this a screen-reader user hears
   * "select 019fcda7-7718-77e3" — a control they cannot identify, on the one interaction whose next step is
   * a bulk action. Defaults to the FIRST column's search value, which is the name column by convention on
   * every table in this app; falls back to the key only when there is nothing better.
   */
  rowLabel?: (row: T) => string;
  /** Called with the selected row keys whenever the selection changes. */
  onSelectionChange?: (keys: string[]) => void;
  /** Controls that belong beside the filter — a status dropdown, a date range. Rendered right-aligned. */
  toolbar?: ReactNode;
  /** Rendered in the selection footer. Receives the selected keys and a clear callback. */
  bulkActions?: (selected: string[], clear: () => void) => ReactNode;
  /**
   * Declarative verbs for the selection bar. Supplying these IMPLIES `selectable` — a set of actions with no
   * way to choose what they act on is not a feature.
   */
  rowActions?: Array<RowAction<T>>;
  /**
   * Data attributes for the `<tr>` — e.g. `{ "data-owned": "yes" }`.
   *
   * ⛔ THE ROW IS THE UNIT A TEST SCOPES TO, and without this the state has to be stamped on a span inside
   * some cell instead. That reads as equivalent and is not: `row.textContent` then covers ONE column, so an
   * assertion like "the owned row names its owner" silently checks the wrong half of the row and passes for
   * the wrong reason. Converting a list to a table is exactly when that breaks, because `<li>` was the row
   * and a cell is not.
   */
  rowAttrs?: (row: T) => Record<string, string>;
  /**
   * Content revealed beneath a row, full width. Return `null` for rows that do not expand.
   *
   * ⛔ RENDERED IN A `<tr>` OF ITS OWN, spanning every column — not inside a cell. A nested panel inside one
   * column is constrained to that column's width, so a member roster would render in the space taken by a
   * count. The row below is the only placement that gives it the table's full width.
   */
  expandable?: (row: T) => ReactNode | null;
  /** Keep bulk actions out of the way until a row is selected on dense tables. */
  selectionBar?: "always" | "active";
}) {
  const searchable = columns.some((c) => c.sortValue);
  const showFilter = filterable ?? searchable;
  const [query, setQuery] = useState("");
  const [sort, setSort] = useState<{ key: string; dir: 1 | -1 } | null>(
    defaultSortKey ? { key: defaultSortKey, dir: 1 } : null,
  );
  const [pageSize, setPageSize] = useState(initialPageSize);
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState<Set<string>>(() => new Set());
  const [expanded, setExpanded] = useState<Set<string>>(() => new Set());

  // The first column is the name column by convention here; using it keeps the checkbox's name meaningful
  // without every call site having to remember a prop.
  const showSelect = selectable || !!rowActions?.length;
  const labelFor = (r: T) =>
    rowLabel?.(r) ??
    (columns[0]?.sortValue ? String(columns[0].sortValue(r)) : rowKey(r));

  const setSel = (next: Set<string>) => {
    setSelected(next);
    onSelectionChange?.([...next]);
  };

  const visible = useMemo(() => {
    let out = rows;
    const q = query.trim().toLowerCase();
    if (q) {
      out = out.filter((r) =>
        columns.some(
          (c) =>
            c.sortValue && String(c.sortValue(r)).toLowerCase().includes(q),
        ),
      );
    }
    if (sort) {
      const col = columns.find((c) => c.key === sort.key);
      if (col?.sortValue) {
        // Copy before sorting: `rows` belongs to the caller and mutating it would reorder their state.
        out = [...out].sort((a, b) => {
          const x = col.sortValue!(a);
          const y = col.sortValue!(b);
          if (typeof x === "number" && typeof y === "number")
            return (x - y) * sort.dir;
          return String(x).localeCompare(String(y)) * sort.dir;
        });
      }
    }
    return out;
  }, [rows, columns, query, sort]);

  // ⛔ THE PAGE INDEX IS CLAMPED AT RENDER, NOT TRUSTED FROM STATE. Rows shrink underneath this component
  // all the time — a revoke, a filter, a refetch — and a page index that was valid a moment ago then points
  // past the end. The result is a table that renders ZERO ROWS while the data is right there, which is the
  // reassuring-empty defect arriving by arithmetic instead of by a failed load.
  //
  // Clamping here rather than in an effect means there is no frame in which the out-of-range value renders.
  const paged = pageSize > 0;
  const lastPage = paged
    ? Math.max(0, Math.ceil(visible.length / pageSize) - 1)
    : 0;
  const safePage = Math.min(page, lastPage);
  const pageRows = paged
    ? visible.slice(safePage * pageSize, safePage * pageSize + pageSize)
    : visible;
  const pageAllSelected =
    pageRows.length > 0 && pageRows.every((r) => selected.has(rowKey(r)));
  // ⚠ HOW MUCH OF THE SELECTION THE OPERATOR CANNOT SEE. Selection survives paging and filtering on
  // purpose; hiding that it did is what would make the applied set differ from the counted one.
  const visibleKeys = new Set(visible.map(rowKey));
  const offscreenSelected = [...selected].filter(
    (k) => !visibleKeys.has(k),
  ).length;

  if (failed) return null;

  // ⛔ THREE EMPTINESSES, NOT ONE, AND THEY ARE DIFFERENT CLAIMS. `failed` (handled above) is "we never found
  // out". `rows.length === 0` is "there are none". A filter matching nothing is "there are some, none match
  // what you typed" — and rendering that third case as the second tells an operator a resource does not
  // exist when it is sitting one keystroke away.
  //
  // > **A FILTER IS A NEW WAY TO MANUFACTURE A REASSURING EMPTY**, on a screen whose whole `failed` prop
  // > exists because of that class. The row count stays visible so the difference is never inferred.
  if (rows.length === 0)
    return isValidElement(empty) && empty.type === EmptyState
      ? empty
      : <EmptyState>{empty}</EmptyState>;

  const toggle = (key: string) =>
    // Re-sorting returns to the first page: the row you were looking at is not where it was, and staying on
    // page 3 of a freshly reordered list lands the operator somewhere arbitrary.
    (
      setPage(0),
      setSort((s: { key: string; dir: 1 | -1 } | null) =>
        s && s.key === key
          ? { key, dir: s.dir === 1 ? -1 : 1 }
          : { key, dir: 1 },
      )
    );

  return (
    <div className="tnx-datatable">
      {(showFilter || toolbar) && (
        <div className="tnx-table-toolbar mb-3 flex min-w-0 flex-wrap items-center justify-between gap-2 border-b border-white/[.08] pb-3">
          {showFilter ? (
            <input
              type="search"
              value={query}
              onChange={(e) => {
                setQuery(e.target.value);
                // ⛔ NARROWING RETURNS TO PAGE ONE. Typing while on page 3 of a list that now has four
                // matches would show an empty table — the operator's own search reading as "nothing exists".
                setPage(0);
              }}
              placeholder={`Search ${caption.toLowerCase()}…`}
              aria-label={`Filter ${caption}`}
              className="h-9 min-w-[16rem] flex-1 rounded-md border border-white/10 bg-black/25 px-3 text-cell text-ink-heading placeholder:text-ink-faint focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent-400"
            />
          ) : (
            <span />
          )}
          {toolbar}
        </div>
      )}
      {/* THE SELECTION BAR, ABOVE THE TABLE. Always present when the table is selectable — an empty-state bar that says
          "0 selected" teaches where the count will appear, and a bar that only materialises on the first
          click moves the layout under the operator's cursor. */}
      {showSelect && (selectionBar === "always" || selected.size > 0) && (
        <div className="tnx-table-selection mb-3 flex flex-wrap items-center justify-between gap-3 rounded-md border border-white/10 bg-black/20 px-3 py-2 text-xs">
          <span className="text-ink-secondary">
            <span className="tabular-nums text-slate-300">{selected.size}</span>{" "}
            selected
            {/* ⛔ THE HALF THAT PREVENTS A SURPRISE. An action applies to the whole selection, including rows
                a filter or a page turn has hidden. Saying so is the difference between a bulk action the
                operator authorised and one they merely appeared to. */}
            {offscreenSelected > 0 && (
              <span className="ml-1 text-warn">
                ({offscreenSelected} not visible under the current filter)
              </span>
            )}
            {selected.size > 0 && (
              <button
                type="button"
                onClick={() => setSel(new Set())}
                className="ml-2 underline hover:text-slate-300"
              >
                Clear
              </button>
            )}
            {/* Selecting everything is possible, but it is its own control and it says the number. */}
            {!pageAllSelected || visible.length <= pageRows.length ? null : (
              <button
                type="button"
                onClick={() => setSel(new Set(visible.map(rowKey)))}
                className="ml-2 underline hover:text-slate-300"
              >
                Select all {visible.length} matching
              </button>
            )}
          </span>
          <span className="flex items-center gap-2">
            {selected.size === 0 ? (
              <span className="text-ink-tertiary">
                Select one or more rows to act on them
              </span>
            ) : (
              <>
                {rowActions?.map((a) => {
                  const chosen = rows.filter((r) => selected.has(rowKey(r)));
                  const eligible = chosen.filter((r) => !a.unavailable?.(r));
                  const arityOK =
                    a.arity === "single"
                      ? chosen.length === 1
                      : chosen.length > 0;
                  // ⛔ THE FIRST REASON WINS AND IS SHOWN. A disabled control with no explanation is a
                  // dead end an operator cannot reason about — they cannot tell "not allowed" from "broken".
                  const reason =
                    chosen.map((r) => a.unavailable?.(r)).find(Boolean) ??
                    undefined;
                  const blocked = !arityOK || eligible.length === 0;
                  return (
                    <span key={a.key} className="flex items-center gap-1">
                      {/* ⚠ THE PARTIAL COUNT, SAID BEFORE THE CLICK. A selection is almost never uniform,
                          and an action that quietly applies to a subset leaves the operator believing they
                          did something they did not do. */}
                      {!blocked && eligible.length < chosen.length && (
                        <span className="text-warn" title={reason}>
                          {eligible.length} of {chosen.length}
                        </span>
                      )}
                      <Button
                        size="sm"
                        variant={a.danger ? "danger" : "ghost"}
                        disabled={blocked}
                        title={
                          !arityOK && a.arity === "single"
                            ? `${a.label} applies to exactly one row at a time`
                            : eligible.length === 0
                              ? reason
                              : undefined
                        }
                        onClick={() => a.run(eligible)}
                      >
                        {a.label}
                      </Button>
                    </span>
                  );
                })}
                {bulkActions?.([...selected], () => setSel(new Set()))}
              </>
            )}
          </span>
        </div>
      )}

      <div
        tabIndex={0}
        role="region"
        aria-label={`${caption} table scroll area`}
        className="tnx-table-scroll overflow-x-auto rounded-sm focus-visible:outline focus-visible:outline-2 focus-visible:outline-accent-400"
      >
        <table className="w-full text-left text-sm">
          <caption className="sr-only">{caption}</caption>
          <thead>
            {/* Sticky: on a long roster the header is the only thing telling you what a column means, and
                scrolling past it turns every cell into an unlabelled string. */}
            <tr
              className={
                "sticky top-0 z-10 text-[12px] uppercase tracking-wide text-slate-500 " +
                (variant === "flat" ? "bg-white/[.025]" : "bg-ink-900")
              }
            >
              {showSelect && (
                <th
                  scope="col"
                  className="w-8 border-b border-white/10 py-1.5 pl-3 pr-2"
                >
                  {/* ⛔ THIS BOX SELECTS THE PAGE, AND ITS LABEL SAYS SO. A header checkbox that quietly
                      means "all 500 matches" is how a bulk revoke becomes an outage — the operator sees ten
                      rows and reasons about ten. Selecting everything is offered separately, by a control
                      that states the number out loud. */}
                  <input
                    type="checkbox"
                    aria-label={`Select all ${pageRows.length} on this page`}
                    checked={pageAllSelected}
                    ref={(el) => {
                      // Indeterminate is a DOM property, not an attribute — a partly-selected page must not
                      // render as either fully selected or untouched.
                      if (el)
                        el.indeterminate =
                          !pageAllSelected &&
                          pageRows.some((r) => selected.has(rowKey(r)));
                    }}
                    onChange={() => {
                      const next = new Set(selected);
                      if (pageAllSelected)
                        pageRows.forEach((r) => next.delete(rowKey(r)));
                      else pageRows.forEach((r) => next.add(rowKey(r)));
                      setSel(next);
                    }}
                    className="h-3.5 w-3.5 rounded border-white/20 bg-white/5 accent-slate-400"
                  />
                </th>
              )}
              {columns.map((c, i) => {
                const active = sort?.key === c.key;
                return (
                  <th
                    key={c.key}
                    scope="col"
                    // SA-UX-4: cells are named by column key so stylesheets size a column by WHAT it is, not
                    // where it is. A positional width moves onto the wrong column when one is added.
                    data-column={c.key}
                    aria-sort={
                      active
                        ? sort!.dir === 1
                          ? "ascending"
                          : "descending"
                        : undefined
                    }
                    // ⚠ A RIGHT-ALIGNED COLUMN NEEDS PADDING ON ITS *LEFT*, not only its right. `pr-4`
                    // alone pushes a numeric column's content to its own right edge, where it lands flush
                    // against the next column's left edge — "0" and a role select ended up touching, and
                    // the eye reads two adjacent columns as one field.
                    // ⚠ THE FIRST COLUMN NEEDS LEFT PADDING OR IT TOUCHES THE TABLE'S EDGE. Every cell had
                    // `pr-4` and nothing on the left, so column one sat flush against the container while
                    // every other column had a gap in front of it — the row read as starting at a hard edge
                    // rather than inside a surface. `i === 0` also covers the checkbox column, which is
                    // rendered separately and had the same problem.
                    className={`border-b border-white/10 py-1.5 pr-4 font-medium ${i === 0 && !showSelect ? "pl-3" : ""} ${c.numeric ? "pl-6 text-right" : ""}`}
                  >
                    {c.sortValue ? (
                      <button
                        type="button"
                        onClick={() => toggle(c.key)}
                        className="inline-flex items-center gap-1 uppercase tracking-wide hover:text-slate-300"
                      >
                        {c.header}
                        {/* ⛔ AN SVG, NOT A CHARACTER, AND THAT IS NOT A STYLE CHOICE. A text glyph lands in
                            the header's textContent, so `<th>` text becomes "Member↕" and every test and
                            query that names a column by its header stops matching. `aria-hidden` does not
                            help: it removes the glyph from the accessibility tree, not from the text. An
                            icon with no text node leaves the column's NAME exactly what it says it is. */}
                        <svg
                          aria-hidden
                          viewBox="0 0 8 12"
                          className={`h-2.5 w-2 shrink-0 ${active ? "text-slate-300" : "text-slate-700"}`}
                          fill="currentColor"
                        >
                          {(!active || sort!.dir === 1) && (
                            <path d="M4 0 L8 5 L0 5 Z" />
                          )}
                          {(!active || sort!.dir === -1) && (
                            <path d="M4 12 L0 7 L8 7 Z" />
                          )}
                        </svg>
                      </button>
                    ) : (
                      c.header
                    )}
                  </th>
                );
              })}
            </tr>
          </thead>
          <tbody>
            {pageRows.map((r: T, i: number) => {
              const key = rowKey(r);
              const isOpen = expanded.has(key);
              const toggle = () =>
                setExpanded((e) => {
                  const n = new Set(e);
                  if (n.has(key)) n.delete(key);
                  else n.add(key);
                  return n;
                });
              const panel = isOpen ? expandable?.(r) : null;
              return (
                <Fragment key={key}>
                  <tr
                    {...(rowAttrs?.(r) ?? {})}
                    data-selected={selected.has(key) || undefined}
                    data-expanded={isOpen || undefined}
                    // Zebra + hover: scanning across a wide row is where the eye loses its line, and this is
                    // presentation only — never the carrier of a state the row needs to announce in words.
                    className={
                      variant === "flat"
                        ? "border-b border-white/[.06] hover:bg-white/[.035]"
                        : `border-b border-white/5 hover:bg-white/[0.06] ${i % 2 ? "bg-white/[0.02]" : ""}`
                    }
                  >
                    {showSelect && (
                      <td className="w-8 py-1.5 pl-3 pr-2 align-middle">
                        <input
                          type="checkbox"
                          aria-label={`Select ${labelFor(r)}`}
                          checked={selected.has(rowKey(r))}
                          onChange={() => {
                            const next = new Set(selected);
                            if (next.has(rowKey(r))) next.delete(rowKey(r));
                            else next.add(rowKey(r));
                            setSel(next);
                          }}
                          className="h-3.5 w-3.5 rounded border-white/20 bg-white/5 accent-slate-400"
                        />
                      </td>
                    )}
                    {columns.map((c, i) => (
                      <td
                        key={c.key}
                        data-column={c.key}
                        className={`py-1.5 pr-4 align-middle ${i === 0 && !showSelect ? "pl-3" : ""} ${c.numeric ? "pl-6 text-right tabular-nums" : ""}`}
                      >
                        {c.cell(r, { expanded: isOpen, toggle })}
                      </td>
                    ))}
                  </tr>
                  {/* ⚠ The panel is a row, so it inherits the table's width rather than a column's. */}
                  {panel && (
                    <tr>
                      <td
                        colSpan={columns.length + (showSelect ? 1 : 0)}
                        className="px-0 pb-3"
                      >
                        {panel}
                      </td>
                    </tr>
                  )}
                </Fragment>
              );
            })}
          </tbody>
        </table>
      </div>
      {/* ⛔ THE FOOTER ONLY EXISTS WHEN IT HAS SOMETHING TO SAY, and the first version of this got it wrong
          in exactly the way the pager comment warned against. "No pager when everything fits" hid the page
          BUTTONS and left the rows-per-page control and the range behind — so a five-row table carried
          "Rows per page [25]   1–5 of 5", a control that can only no-op and a range that restates the
          obvious. Repeated on every table on a screen, that is more chrome than content.

          It renders when there is MORE THAN ONE PAGE (there is somewhere to go, and a size worth changing),
          or when a FILTER is narrowing (the "3 of 47" that stops a filtered view reading as a short one).
          On a table that fits and is unfiltered it renders nothing at all. */}
      {paged && (lastPage > 0 || query.trim() !== "") && (
        <div className="tnx-table-footer mt-2 flex flex-wrap items-center justify-between gap-3 border-t border-white/5 pt-2 text-[12px] text-ink-secondary">
          {/* ⚠ ABSENT WHEN EVERYTHING FITS — changing "rows per page" on a table showing all of them does
              nothing, and a control whose every value produces the same screen teaches that the controls
              here are decorative. */}
          {lastPage > 0 ? (
            <label className="flex items-center gap-1.5">
              <span>Rows per page</span>
              <select
                aria-label="Rows per page"
                value={pageSize}
                onChange={(e) => {
                  setPageSize(Number(e.target.value));
                  // Resizing changes what "page 3" means; returning to the first page is the only
                  // interpretation that cannot land the operator past the end.
                  setPage(0);
                }}
                className="rounded border border-white/10 bg-white/5 px-1.5 py-0.5 text-[12px] text-slate-300 focus:outline-none"
              >
                {[10, 25, 50, 100].map((n) => (
                  <option key={n} value={n}>
                    {n}
                  </option>
                ))}
              </select>
            </label>
          ) : (
            <span />
          )}

          {/* ⚠ THE RANGE DESCRIBES THE VIEW *AND* THE WHOLE, because with a pager the two are almost never
              the same number. And when a filter is on, the total it was filtered FROM stays visible, so the
              narrowing is never something the operator has to infer. */}
          <span className="tabular-nums">
            {visible.length === 0
              ? `0 of ${rows.length}`
              : lastPage === 0
                ? // One page: the RANGE is noise ("1–5 of 5"), but the fact that a filter narrowed it is not.
                  `${visible.length} of ${rows.length}`
                : `${safePage * pageSize + 1}–${Math.min((safePage + 1) * pageSize, visible.length)} of ${visible.length}` +
                  (query.trim() ? ` (filtered from ${rows.length})` : "")}
          </span>

          {lastPage > 0 ? (
            <div className="flex items-center gap-1">
              <PagerButton
                label="Previous page"
                disabled={safePage === 0}
                onClick={() => setPage(safePage - 1)}
              >
                ‹
              </PagerButton>
              {pageWindow(safePage, lastPage).map((n, i) =>
                n === null ? (
                  <span key={`gap-${i}`} className="px-1 text-slate-700">
                    …
                  </span>
                ) : (
                  <button
                    key={n}
                    type="button"
                    aria-label={`Page ${n + 1}`}
                    aria-current={n === safePage ? "page" : undefined}
                    onClick={() => setPage(n)}
                    className={`min-w-[1.75rem] rounded border px-1.5 py-0.5 tabular-nums ${
                      n === safePage
                        ? "border-white/25 bg-white/10 text-ink-heading"
                        : "border-white/10 text-slate-400 hover:bg-white/5"
                    }`}
                  >
                    {n + 1}
                  </button>
                ),
              )}
              <PagerButton
                label="Next page"
                disabled={safePage >= lastPage}
                onClick={() => setPage(safePage + 1)}
              >
                ›
              </PagerButton>
            </div>
          ) : (
            <span />
          )}
        </div>
      )}

      {/* ⛔ THE THIRD EMPTINESS, SAID IN WORDS. Never the `empty` copy — that one claims none exist. */}
      {visible.length === 0 && (
        <p className="py-6 text-center text-xs text-ink-secondary">
          No {caption.toLowerCase()} match{" "}
          <span className="font-mono text-slate-300">{query}</span>.{" "}
          <button
            type="button"
            onClick={() => setQuery("")}
            className="underline hover:text-slate-300"
          >
            Clear filter
          </button>{" "}
          to see all {rows.length}.
        </p>
      )}
    </div>
  );
}
