## Release checklist - {{VERSION}}

- [ ] Desktop installers: `published-assets.json` lists the installers the release publishes; where the macOS or Windows switch is on, `desktop-macos` passed "verify the signatures and notarization" and `desktop-windows` passed "verify the Authenticode signatures", and the release lists each published installer (.dmg, -setup.exe, .AppImage, .deb, .rpm) and the `keylatch-desktop-<version>_checksums.txt` file, each with `.sig` and `.pem`
- [ ] Where a signing switch is on: `codesign -dv --verbose=2` on the macOS CLI binary shows the Team ID, and `Get-AuthenticodeSignature` on `keylatch.exe` is `Valid`
- [ ] Published desktop installers open on a clean macOS host (no Gatekeeper prompt beyond the download notice) and a clean Windows host (signed publisher shown)
- [ ] Homebrew formula updated - `brew tap keylatch/tap && brew install keylatch && keylatch --version`
- [ ] Scoop manifest updated - `scoop install keylatch && keylatch --version`
- [ ] cosign signatures verified on all CLI artifacts - `cosign verify-blob --certificate-identity-regexp "^https://github\.com/keylatch/keylatch/\.github/workflows/release\.yml@refs/tags/{{VERSION}}$" --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate <checksums>.pem --signature <checksums>.sig <checksums>`, then `sha256sum -c` against the signed checksum file
- [ ] SBOM attached to release (`.cdx.json` + `.spdx.json` present on GitHub Release)
- [ ] Release notes published at keylatch.dev/release-notes/{{VERSION}}
