// StepGateway — start the local gateway agents use to reach your providers.
import { useEffect } from "react";
import { useSession, canUseGateway } from "@/lib/session";
import { Button } from "@/components/ui/button";
import { useGateway } from "@/stores/gateway";

/** The gateway routes exist from admin scope up; a lower session skips the step. */
export function StepGateway({ onSuccess }: { onSuccess: () => void }) {
  const allowed = canUseGateway(useSession());
  useEffect(() => {
    if (!allowed) onSuccess();
  }, [allowed, onSuccess]);
  return allowed ? <GatewayStep onSuccess={onSuccess} /> : null;
}

function GatewayStep({ onSuccess }: { onSuccess: () => void }) {
  const { status, busy, error, refresh, start } = useGateway();

  useEffect(() => {
    void refresh();
  }, [refresh]);

  const running = status?.running ?? false;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-xl font-semibold text-foreground">Start the gateway</h2>
        <p className="text-sm text-muted-foreground mt-1">
          Agents never receive your provider key. They call the local gateway with a short-lived token, and the gateway adds the key on its way out.
        </p>
      </div>

      {running ? (
        <div className="space-y-3">
          <p className="rounded-md bg-emerald-50 dark:bg-emerald-950/30 border border-emerald-200 dark:border-emerald-800/50 px-3 py-2 text-sm text-emerald-700 dark:text-emerald-300" role="status">
            The gateway is running on {status?.address}.
          </p>
          <Button type="button" className="w-full" onClick={onSuccess}>
            Continue
          </Button>
        </div>
      ) : (
        <div className="flex gap-3">
          <Button type="button" className="flex-1" disabled={busy !== null || !status} onClick={() => void start().then((ok) => ok && onSuccess())}>
            {busy === "start" ? "Starting…" : "Start gateway"}
          </Button>
          <Button type="button" variant="outline" onClick={onSuccess}>
            Skip
          </Button>
        </div>
      )}

      {error && (
        <p className="whitespace-pre-wrap rounded-md border border-destructive/30 bg-destructive/10 px-3 py-2 text-sm text-destructive" role="alert">
          {error}
        </p>
      )}
    </div>
  );
}
