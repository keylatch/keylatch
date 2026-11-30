// StepInstallCLI — optional CLI install nudge. The browser UI cannot install anything,
// so it shows the package-manager command; the desktop app is the only place that installs.
import { useState } from "react";
import { safeInvoke as invoke } from "@/lib/tauri";

export const INSTALL_COMMAND = "brew install keylatch/tap/keylatch";

const isDesktop = () => typeof window !== "undefined" && "__TAURI_INTERNALS__" in window;

export function StepInstallCLI() {
  const [status, setStatus] = useState<"idle" | "installing" | "ok" | "error">("idle");

  if (!isDesktop()) {
    return (
      <p className="text-sm text-muted-foreground">
        Want the CLI? Install it with{" "}
        <code className="font-mono text-foreground">{INSTALL_COMMAND}</code>, then run{" "}
        <code className="font-mono text-foreground">keylatch --help</code>.
      </p>
    );
  }

  const install = async (e: React.MouseEvent) => {
    e.preventDefault();
    setStatus("installing");
    try {
      await invoke("install_cli");
      setStatus("ok");
    } catch {
      setStatus("error");
    }
  };

  if (status === "ok") {
    return (
      <p className="text-sm text-muted-foreground">
        CLI installed — run <code className="font-mono text-foreground">keylatch --help</code> to get started.
      </p>
    );
  }

  return (
    <p className="text-sm text-muted-foreground">
      Want the CLI?{" "}
      <a
        href="#"
        onClick={install}
        className="text-foreground underline underline-offset-2 hover:opacity-70 transition-opacity"
      >
        {status === "installing" ? "Installing…" : "Install keylatch CLI"}
      </a>
      {status === "error" && (
        <span className="ml-2 text-destructive">Failed — install it with {INSTALL_COMMAND} instead.</span>
      )}
    </p>
  );
}
