import { useState, type FormEvent } from "react";
import { Button, Field, Input } from "./ui";
import { idpGroupIdHelp } from "../lib/idpsyncview";

/**
 * Maps one directory group to a new Tunnex group by an ID that is typed in.
 *
 * This is what "Enter an ID instead" opens in `IdpGroupPicker`, for a directory that cannot be listed
 * (SSO-UX-1 D10). The form owns only what was typed. `onMap` does the request and answers whether it
 * was accepted, and the fields are cleared only then.
 *
 * With an ID typed in, the name is required: the console no longer lets a group be named after an ID.
 */
export function IdpGroupMapForm({
  provider,
  disabled,
  mapping,
  onMap,
}: {
  provider: string;
  disabled: boolean;
  mapping: boolean;
  onMap: (idpGroupId: string, name: string) => Promise<boolean>;
}) {
  const [idpGroupId, setIdpGroupId] = useState("");
  const [name, setName] = useState("");

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (await onMap(idpGroupId.trim(), name.trim())) {
      setIdpGroupId("");
      setName("");
    }
  }

  return (
    <form
      onSubmit={submit}
      className="mt-3 space-y-2"
      data-testid={`idp-map-form-${provider}`}
    >
      <Field label="Directory group ID">
        <Input
          value={idpGroupId}
          onChange={(e) => setIdpGroupId(e.target.value)}
          autoComplete="off"
          required
          disabled={disabled}
        />
      </Field>
      <p className="text-xs text-slate-600">{idpGroupIdHelp(provider)}</p>
      <Field label="Tunnex group name">
        <Input
          value={name}
          onChange={(e) => setName(e.target.value)}
          autoComplete="off"
          required
          disabled={disabled}
        />
      </Field>
      <Button type="submit" disabled={mapping || disabled}>
        {mapping ? "Mapping…" : "Map group"}
      </Button>
    </form>
  );
}
