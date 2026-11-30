// StepInstallCLI — optional CLI install nudge. The UI is served from a local page that
// cannot run installers, so it shows the package-manager command in the browser and the desktop app alike.

export const INSTALL_COMMAND = "brew install keylatch/tap/keylatch";

export function StepInstallCLI() {
  return (
    <p className="text-sm text-muted-foreground">
      Want the CLI? Install it with{" "}
      <code className="font-mono text-foreground">{INSTALL_COMMAND}</code>, then run{" "}
      <code className="font-mono text-foreground">keylatch --help</code>.
    </p>
  );
}
