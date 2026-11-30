// StepInstallCLI — optional CLI install nudge. This page cannot run an installer, so it
// shows the package-manager commands and points to the installation guide, the same in the
// browser and the desktop app. The wording follows docs/installation.md: releases are on
// Homebrew and Scoop, and a pre-release (a hyphenated tag) is installed from its release download.

export const INSTALL_DOC_URL = "https://github.com/keylatch/keylatch/blob/main/docs/installation.md";
export const INSTALL_COMMAND = "brew install keylatch/tap/keylatch";
export const SCOOP_COMMAND = "scoop bucket add keylatch https://github.com/keylatch/scoop; scoop install keylatch";

export function StepInstallCLI() {
  return (
    <div className="space-y-1 text-sm text-muted-foreground">
      <p>Want the CLI too? Install it with your package manager.</p>
      <p>
        macOS or Linux: <code className="font-mono text-foreground">{INSTALL_COMMAND}</code>
      </p>
      <p>
        Windows: <code className="font-mono text-foreground">{SCOOP_COMMAND}</code>
      </p>
      <p>
        The{" "}
        <a
          href={INSTALL_DOC_URL}
          target="_blank"
          rel="noreferrer"
          className="text-foreground underline underline-offset-2 hover:opacity-70 transition-opacity"
        >
          installation guide
        </a>{" "}
        also covers Linux release downloads and pre-releases.
      </p>
    </div>
  );
}
