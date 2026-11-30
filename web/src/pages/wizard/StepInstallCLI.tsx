// StepInstallCLI — optional CLI install nudge. This page cannot run an installer, so it
// shows how to install from a terminal, the same in the browser and the desktop app.
// Pre-releases are published as release downloads only; Homebrew and Scoop carry stable releases.

export const INSTALL_DOC_URL = "https://github.com/keylatch/keylatch/blob/main/docs/installation.md";
export const INSTALL_COMMAND = "brew install keylatch/tap/keylatch";

export function StepInstallCLI() {
  return (
    <div className="space-y-1 text-sm text-muted-foreground">
      <p>
        Want the CLI? Download a release and run its installer script, as described in the{" "}
        <a
          href={INSTALL_DOC_URL}
          target="_blank"
          rel="noreferrer"
          className="text-foreground underline underline-offset-2 hover:opacity-70 transition-opacity"
        >
          installation guide
        </a>
        .
      </p>
      <p>
        Stable releases are also on Homebrew (
        <code className="font-mono text-foreground">{INSTALL_COMMAND}</code>) and Scoop.
      </p>
    </div>
  );
}
