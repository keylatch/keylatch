// src/wizard.rs — Tauri IPC commands for the first-run wizard.
//
// Choosing a backend, connecting a provider, starting the gateway and issuing
// tokens go through the sidecar's HTTP API from the WebView, which holds the
// session, so the browser UI and the app share one implementation. Only
// actions that must run in the app's own process live here.

use tauri::command;

/// install_cli copies the keylatch binary to ~/bin/keylatch and updates
/// shell RC files. Called by the wizard Done step (optional).
#[command]
pub async fn install_cli() -> Result<(), String> {
    let home = std::env::var("HOME").map_err(|e| format!("install_cli: HOME: {e}"))?;
    let bin_dir = std::path::PathBuf::from(&home).join("bin");
    std::fs::create_dir_all(&bin_dir)
        .map_err(|e| format!("install_cli: create ~/bin: {e}"))?;

    // Copy the current executable as "keylatch".
    let src = std::env::current_exe()
        .map_err(|e| format!("install_cli: current_exe: {e}"))?;
    let dst = bin_dir.join("keylatch");
    std::fs::copy(&src, &dst)
        .map_err(|e| format!("install_cli: copy binary: {e}"))?;

    // Append PATH export to shell RC files if not already present.
    let export_line = "export PATH=\"$HOME/bin:$PATH\"";
    for rc in &[".zshrc", ".bashrc"] {
        let rc_path = std::path::PathBuf::from(&home).join(rc);
        if rc_path.exists() {
            let contents = std::fs::read_to_string(&rc_path).unwrap_or_default();
            if !contents.contains(export_line) {
                let mut f = std::fs::OpenOptions::new()
                    .append(true)
                    .open(&rc_path)
                    .map_err(|e| format!("install_cli: open {rc}: {e}"))?;
                use std::io::Write;
                writeln!(f, "\n# Added by Keylatch\n{export_line}")
                    .map_err(|e| format!("install_cli: write {rc}: {e}"))?;
            }
        }
    }
    Ok(())
}
