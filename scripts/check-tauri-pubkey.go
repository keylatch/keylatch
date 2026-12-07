//go:build ignore

package main

import (
	"encoding/json"
	"fmt"
	"os"
)

// Verifies that tauri.conf.json has a non-empty updater pubkey whenever it
// configures an updater. It reads only the committed configuration and never
// the private signing key, so it runs in jobs that hold no secrets.
func main() {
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
		fmt.Fprintln(os.Stderr, "ERROR: tauri.conf.json configures an updater without a pubkey; set plugins.updater.pubkey before shipping")
		os.Exit(1)
	}
	fmt.Println("pubkey OK — updater pubkey present in tauri.conf.json")
}
