// StepInstallCLI — optional CLI install nudge. This page cannot run an installer, so it
// points to the installation guide, the same in the browser and the desktop app.
// The wording follows docs/installation.md: Homebrew and Scoop carry stable releases only,
// and a pre-release is installed from its release download.

export const INSTALL_DOC_URL = "https://github.com/keylatch/keylatch/blob/main/docs/installation.md#pre-releases";
export const INSTALL_COMMAND = "brew install keylatch/tap/keylatch";

export function StepInstallCLI() {
  return (
    <div className="space-y-1 text-sm text-muted-foreground">
      <p>
        Want the CLI? Homebrew and Scoop carry stable releases only. To install a pre-release, download it from its
        release page; the{" "}
        <a
          href={INSTALL_DOC_URL}
          target="_blank"
          rel="noreferrer"
          className="text-foreground underline underline-offset-2 hover:opacity-70 transition-opacity"
        >
          installation guide
        </a>{" "}
        has the steps for Linux, macOS and Windows.
      </p>
      <p>
        For a stable release on macOS or Linux:{" "}
        <code className="font-mono text-foreground">{INSTALL_COMMAND}</code>
      </p>
    </div>
  );
}
