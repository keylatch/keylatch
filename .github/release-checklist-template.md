## Release checklist - {{VERSION}}

- [ ] Desktop installers (when `DESKTOP_ARTIFACTS_PUBLISH` is `true`): `desktop / macos` passed "verify the signatures and notarization", `desktop / windows` passed "verify the Authenticode signatures", and the release lists the .dmg, -setup.exe, .AppImage, .deb, .rpm and the `keylatch-desktop-<version>_checksums.txt` file, each with `.sig` and `.pem`
- [ ] Desktop installers open on a clean macOS host (no Gatekeeper prompt beyond the download notice) and a clean Windows host (signed publisher shown)
- [ ] Homebrew formula updated - `brew tap keylatch/tap && brew install keylatch && keylatch --version`
- [ ] Scoop manifest updated - `scoop install keylatch && keylatch --version`
- [ ] cosign signatures verified on all CLI artifacts - `keylatch verify --self`
- [ ] SBOM attached to release (`.cdx.json` + `.spdx.json` present on GitHub Release)
- [ ] Release notes published at keylatch.dev/release-notes/{{VERSION}}
