// InstallCliTool — the desktop app's "Install command line tool" action. The shell does the
// install and answers with a status and a sentence; this shows both. In a browser there is
// nothing to offer, because `keylatch ui` already runs from the command line tool.
import { useState } from "react";
import { Button } from "@/components/ui/button";
import { canInstallCli, installCli, type CliInstallResult } from "@/lib/cliInstall";

export const INSTALL_DOC_URL = "https://github.com/keylatch/keylatch/blob/main/docs/installation.md";

const NOT_RUN: CliInstallResult = {
  status: "failed",
  message: "The app could not install the command line tool.",
  path: null,
  version: null,
  next: "Install it with your package manager instead; the installation guide lists the commands.",
};

export function InstallCliTool() {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<CliInstallResult | null>(null);
  if (!canInstallCli()) return null;

  const run = async () => {
    setBusy(true);
    setResult(null);
    try {
      setResult(await installCli());
    } catch {
      setResult(NOT_RUN);
    } finally {
      setBusy(false);
    }
  };

  const good = result?.status === "installed" || result?.status === "already_installed";
  return (
    <div className="space-y-2 text-sm text-muted-foreground" data-testid="install-cli">
      <p>Want the keylatch command in a terminal too?</p>
      <Button type="button" variant="outline" className="w-full" disabled={busy} onClick={run}>
        Install command line tool
      </Button>
      {result && (
        <div role={good ? "status" : "alert"} data-status={result.status} className="space-y-1">
          <p className={good ? "text-foreground" : undefined}>{result.message}</p>
          {result.next && <p>{result.next}</p>}
          {result.status === "failed" && (
            <a
              href={INSTALL_DOC_URL}
              target="_blank"
              rel="noreferrer"
              className="text-foreground underline underline-offset-2 hover:opacity-70 transition-opacity"
            >
              installation guide
            </a>
          )}
        </div>
      )}
    </div>
  );
}
