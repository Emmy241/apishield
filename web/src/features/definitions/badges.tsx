import type { AuthRequirement } from "../../api/client";

/** HTTP method as plain text in a neutral badge: meaning never depends on colour. */
export function MethodBadge({ method }: { method: string }) {
  return (
    <span className="inline-block min-w-14 rounded-sm border border-border bg-surface-muted px-1.5 py-0.5 text-center font-mono text-xs font-semibold">
      {method}
    </span>
  );
}

const AUTH: Record<AuthRequirement, { label: string; icon: string; className: string }> = {
  // Neutral on purpose: a declared requirement is not evidence that it is enforced.
  required: { label: "Required", icon: "🔒", className: "text-ink" },
  optional: { label: "Optional", icon: "◐", className: "text-warning" },
  none: { label: "None declared", icon: "○", className: "text-warning" },
};

/** Declared authentication, as written in the document. This is not a test result. */
export function AuthBadge({ auth }: { auth: AuthRequirement }) {
  const a = AUTH[auth];
  return (
    <span className={`inline-flex items-center gap-1 text-xs font-medium ${a.className}`}>
      <span aria-hidden="true">{a.icon}</span>
      {a.label}
    </span>
  );
}
