// Typing into a SecretInput in a test.
//
// SecretInput accepts a change only after a native event the BROWSER produced (`isTrusted`), and jsdom
// cannot produce one: every event a test dispatches is untrusted, exactly like one a script or an
// extension dispatches. So the component has one narrow seam, `secretInputTrust.isTrusted`, and these
// helpers replace it for the duration of one gesture. Outside a helper the real rule applies, which
// is what the rejection tests rely on.
import { fireEvent } from "@testing-library/react";
import { secretInputTrust } from "../../src/components/ui";

/** Runs `gesture` as if the browser itself had produced the events it dispatches. */
export function asThePerson<T>(gesture: () => T): T {
  const real = secretInputTrust.isTrusted;
  secretInputTrust.isTrusted = () => true;
  try {
    return gesture();
  } finally {
    secretInputTrust.isTrusted = real;
  }
}

/** A native `beforeinput`, as the browser sends before it changes a field. */
export function beforeInput(field: HTMLElement, inputType: string) {
  field.dispatchEvent(new InputEvent("beforeinput", { bubbles: true, inputType }));
}

/** What a person does: focus the field, type (or delete), and the value changes. */
export function typeSecret(field: HTMLElement, value: string) {
  fireEvent.focus(field);
  asThePerson(() => {
    beforeInput(field, value === "" ? "deleteContentBackward" : "insertText");
    fireEvent.change(field, { target: { value } });
  });
  fireEvent.keyUp(field, { key: value.slice(-1) || "Backspace" });
}
