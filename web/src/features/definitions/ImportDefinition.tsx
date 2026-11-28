import { useId, useRef, useState } from "react";
import { Link } from "react-router";
import { api, ApiError, formatBytes, type DefinitionDetail } from "../../api/client";
import { Alert } from "../../components/Alert";
import { Button } from "../../components/Button";

/** Mirrors the server default (APISHIELD_MAX_SPEC_BYTES). The server enforces the real limit;
 * this check only saves uploading a file that would be rejected. */
export const MAX_SPEC_BYTES = 2_000_000;

type Failure = { message: string; problems: string[]; existingId?: string };

function contentTypeFor(fileName: string): string | null {
  const lower = fileName.toLowerCase();
  if (lower.endsWith(".json")) return "application/json";
  if (lower.endsWith(".yaml") || lower.endsWith(".yml")) return "application/yaml";
  return null;
}

function describeFailure(err: unknown): Failure {
  if (!(err instanceof ApiError)) return { message: "The upload could not be sent.", problems: [] };
  const data = (err.data ?? {}) as { problems?: unknown; existing_id?: unknown };
  const problems = Array.isArray(data.problems)
    ? data.problems.filter((p): p is string => typeof p === "string")
    : [];
  switch (err.status) {
    case 409:
      return {
        message: "This exact document is already imported in this project.",
        problems: [],
        ...(typeof data.existing_id === "string" ? { existingId: data.existing_id } : {}),
      };
    case 413:
      return { message: `The document is larger than ${formatBytes(MAX_SPEC_BYTES)}.`, problems };
    case 415:
      return { message: "Upload a .json, .yaml or .yml file.", problems };
    case 403:
      return { message: "Only analysts and owners can import definitions.", problems };
    case 422:
      return { message: `The document was rejected: ${err.detail}`, problems };
    default:
      return { message: err.detail, problems };
  }
}

export function ImportDefinition({
  projectId,
  onImported,
}: {
  projectId: string;
  onImported: (d: DefinitionDetail) => void;
}) {
  const inputId = useId();
  const hintId = `${inputId}-hint`;
  const inputRef = useRef<HTMLInputElement>(null);
  const [busy, setBusy] = useState(false);
  const [failure, setFailure] = useState<Failure | null>(null);

  async function onFile(file: File | undefined) {
    if (!file) return;
    setFailure(null);
    const contentType = contentTypeFor(file.name);
    if (!contentType) {
      setFailure({ message: "Upload a .json, .yaml or .yml file.", problems: [] });
      return;
    }
    if (file.size > MAX_SPEC_BYTES) {
      setFailure({
        message: `The document is larger than ${formatBytes(MAX_SPEC_BYTES)}.`,
        problems: [],
      });
      return;
    }
    setBusy(true);
    try {
      const created = await api.upload<DefinitionDetail>(
        `/api/projects/${projectId}/definitions`,
        await file.arrayBuffer(),
        contentType,
      );
      onImported(created);
    } catch (err) {
      setFailure(describeFailure(err));
    } finally {
      setBusy(false);
      if (inputRef.current) inputRef.current.value = "";
    }
  }

  return (
    <div className="rounded-md border border-border bg-surface p-4">
      <label htmlFor={inputId} className="block text-sm font-medium">
        Import an OpenAPI 3.x document
      </label>
      <p id={hintId} className="mt-1 text-xs text-muted">
        JSON or YAML, up to {formatBytes(MAX_SPEC_BYTES)}. Only local <code>#/</code> references are
        accepted. Server URLs in the document are recorded but never contacted.
      </p>
      <div className="mt-3 flex items-center gap-3">
        <input
          ref={inputRef}
          id={inputId}
          type="file"
          accept=".json,.yaml,.yml,application/json,application/yaml"
          aria-describedby={hintId}
          disabled={busy}
          onChange={(e) => void onFile(e.target.files?.[0])}
          className="text-sm file:mr-3 file:rounded-sm file:border file:border-border file:bg-surface-muted file:px-3 file:py-1.5 file:text-sm"
        />
        {busy && (
          <span role="status" className="text-sm text-muted">
            Importing…
          </span>
        )}
      </div>
      {failure && (
        <Alert tone="danger" className="mt-3">
          {failure.message}
          {failure.problems.length > 0 && (
            <ul className="mt-1 list-disc pl-5">
              {failure.problems.map((p) => (
                <li key={p}>{p}</li>
              ))}
            </ul>
          )}
          {failure.existingId && (
            <>
              {" "}
              <Link
                className="underline"
                to={`/projects/${projectId}/definitions/${failure.existingId}`}
              >
                Open the existing import
              </Link>
            </>
          )}
        </Alert>
      )}
    </div>
  );
}

export function ImportButtonRow({
  canImport,
  onToggle,
  open,
}: {
  canImport: boolean;
  onToggle: () => void;
  open: boolean;
}) {
  if (!canImport) return null;
  return (
    <Button variant={open ? "secondary" : "primary"} onClick={onToggle} aria-expanded={open}>
      {open ? "Close import" : "Import definition"}
    </Button>
  );
}
