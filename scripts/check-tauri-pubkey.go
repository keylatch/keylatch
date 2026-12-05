//go:build ignore

package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// Verifies that tauri.conf.json has a non-empty updater pubkey whenever
// TAURI_SIGNING_PRIVATE_KEY is configured. Full key-pair derivation isn't
// possible without the passphrase and minisign decryption, so we check the
// necessary condition: key present ↔ pubkey present.
func main() {
	privKey := os.Getenv("TAURI_SIGNING_PRIVATE_KEY")
	if privKey == "" {
		fmt.Println("TAURI_SIGNING_PRIVATE_KEY not configured; skipping pubkey check")
		return
	}

	conf, err := os.ReadFile("src-tauri/tauri.conf.json")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	type updater struct {
		Pubkey string `json:"pubkey"`
	}
	var cfg struct {
		Plugins struct {
			Updater *updater `json:"updater"`
		} `json:"plugins"`
		App struct {
			Updater *updater `json:"updater"`
		} `json:"app"`
	}
	if err := json.Unmarshal(conf, &cfg); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if cfg.Plugins.Updater == nil && cfg.App.Updater == nil {
		// The app registers no updater and tauri.conf.json configures none, so the
		// signing key signs nothing and there is no public key to match.
		fmt.Println("no updater is configured in tauri.conf.json; skipping pubkey check")
		return
	}
	var pubkey string
	if cfg.Plugins.Updater != nil {
		pubkey = cfg.Plugins.Updater.Pubkey
	}
	if pubkey == "" && cfg.App.Updater != nil {
		pubkey = cfg.App.Updater.Pubkey
	}

	if pubkey == "" {
		fmt.Fprintln(os.Stderr, "ERROR: TAURI_SIGNING_PRIVATE_KEY is set but tauri.conf.json has no updater pubkey — set plugins.updater.pubkey before shipping")
		os.Exit(1)
	}
	fmt.Println("pubkey OK — updater pubkey present in tauri.conf.json")
}
