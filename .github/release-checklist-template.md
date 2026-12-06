## Release checklist - {{VERSION}}

- [ ] Desktop installers: `published-assets.json` lists the installers the release publishes; where the macOS or Windows switch is on, `desktop-macos` passed "verify the signatures and notarization" and `desktop-windows` passed "verify the Authenticode signatures", and the release lists each published installer (.dmg, -setup.exe, .AppImage, .deb, .rpm) and the `keylatch-desktop-<version>_checksums.txt` file, each with `.sig` and `.pem`
- [ ] Where a signing switch is on: `codesign -dv --verbose=2` on the macOS CLI binary shows the Team ID, and `Get-AuthenticodeSignature` on `keylatch.exe` is `Valid`
- [ ] Published desktop installers open on a clean macOS host (no Gatekeeper prompt beyond the download notice) and a clean Windows host (signed publisher shown)
- [ ] macOS vault identity checked by hand on a Mac with the release build: `keylatch setup --vault keychain` shows the keychain password dialog and finishes once it is answered, a second command asks again, and Cancel gives an error that says what to do. CI does not cover this: the macOS end-to-end job hands the identity over in a file (`KEYLATCH_AGE_IDENTITY`), so the password-on-read access list is covered only by the darwin unit tests and this check
- [ ] Homebrew formula updated - `brew tap keylatch/tap && brew install keylatch && keylatch --version`
- [ ] Scoop manifest updated - `scoop install keylatch && keylatch --version`
- [ ] cosign signatures verified on all CLI artifacts - `cosign verify-blob --certificate-identity-regexp "^https://github\.com/keylatch/keylatch/\.github/workflows/release\.yml@refs/tags/{{VERSION}}$" --certificate-oidc-issuer https://token.actions.githubusercontent.com --certificate <checksums>.pem --signature <checksums>.sig <checksums>`, then `sha256sum -c` against the signed checksum file
- [ ] SBOM attached to release (`.cdx.json` + `.spdx.json` present on GitHub Release)
- [ ] Release notes published at keylatch.dev/release-notes/{{VERSION}}
