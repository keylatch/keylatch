// StepBackend — pick where Keylatch keeps your keys, then check that it works.
import { useEffect } from "react";
import { useBackend } from "@/stores/backend";
import { Loading, ErrorState, EmptyState } from "@/components/state";
import { StepHeading } from "./StepHeading";

interface StepBackendProps {
  /** Called with the chosen backend once it is set up and the check passed. */
  onNext: (backend: string) => void;
}

export function StepBackend({ onNext }: StepBackendProps) {
  const { options, check, loading, loaded, loadError, busy, error, load, choose } = useBackend();

  useEffect(() => {
    void load();
  }, [load]);

  const pick = async (name: string) => {
    if (await choose(name)) onNext(name);
  };

  return (
    <div className="space-y-4">
      <StepHeading>Choose a Credential Backend</StepHeading>
      <p className="text-muted-foreground">Where should Keylatch store your secrets?</p>

      {loading || !loaded ? (
        <Loading label="Loading backends" inline />
      ) : loadError !== null ? (
        <ErrorState error={loadError} what="Could not load the backends" onRetry={() => void load()} />
      ) : (
        <div className="space-y-2">
          {options.map((b) => (
            <div key={b.name} className="space-y-1">
              <button
                type="button"
                className="w-full flex items-center justify-between rounded-lg border border-border px-4 py-3.5 text-left text-sm font-medium text-foreground transition-colors hover:bg-accent hover:border-primary/30 focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:opacity-40 disabled:pointer-events-none"
                onClick={() => void pick(b.name)}
                disabled={!b.available || busy}
              >
                <span>
                  {b.display_name}
                  {!b.available && <span className="ml-1.5 text-xs font-normal text-muted-foreground">(not installed)</span>}
                </span>
              </button>
              {!b.available && b.install_hint && <p className="pl-1 text-xs text-muted-foreground">{b.install_hint}</p>}
            </div>
          ))}
          {options.length === 0 && (
            <EmptyState title="No vault backend" description="This build offers no vault backend." />
          )}
        </div>
      )}

      {busy && <Loading label="Setting up and checking the backend" inline />}
      {check && !check.ok && (
        <p className="rounded-md bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-800/50 px-3 py-2 text-sm text-red-700 dark:text-red-300" role="alert">
          The backend is set up but did not answer: {check.error ?? "unknown error"}
        </p>
      )}
      {error && loadError === null && (
        <p className="rounded-md bg-red-50 dark:bg-red-950/30 border border-red-200 dark:border-red-800/50 px-3 py-2 text-sm text-red-700 dark:text-red-300" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
