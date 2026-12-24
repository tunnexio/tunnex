// NAME-FIX-1: how the console names the signed-in person (account menu button, collapsed avatar, popover).
//
// ⛔ THE STORED NAME FIRST. The label used to be made from the email's local part, so someone invited at
// rajan@… who chose the name "Shawn" saw "Rajan" while the audit log said Shawn. The email label is now a
// fallback for when there is no usable name: an older server that does not send one, a blank name (the
// invite-accept API allows it), or a name equal to the email (Okta directory import stores it that way).

function usableName(name: string | null | undefined, email: string): string {
  const trimmed = (name ?? "").trim().replace(/\s+/g, " ");
  if (!trimmed) return "";
  if (email && trimmed.toLowerCase() === email.trim().toLowerCase()) return "";
  return trimmed;
}

function emailWords(email: string): string[] {
  const local = email.split("@")[0] ?? "";
  return local.split(/[._-]/).filter(Boolean);
}

/** The name shown for the signed-in person. */
export function accountDisplayName(name: string | null | undefined, email: string): string {
  const own = usableName(name, email);
  if (own) return own;
  const words = emailWords(email);
  if (words.length === 0) return email || "Account";
  return words.map((w) => w.charAt(0).toUpperCase() + w.slice(1)).join(" ");
}

/** Two-letter initials: first letters of the first two words, or the first two letters of a single word. */
export function accountInitials(name: string | null | undefined, email: string): string {
  const own = usableName(name, email);
  const words = own ? own.split(" ") : emailWords(email);
  if (words.length === 0) return "?";
  const letters = words.length >= 2 ? [...words[0]][0] + [...words[1]][0] : [...words[0]].slice(0, 2).join("");
  return letters.toUpperCase();
}
