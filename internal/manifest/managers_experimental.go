//go:build experimental

package manifest

// experimentalManagers are the manager backends only an experimental build
// contains; none is enabled.
func experimentalManagers() []Entry {
	return []Entry{
		{ID: "gcp-sm", Category: CategoryManager, Status: Community, Note: "Google Cloud Secret Manager; no live suite has passed yet (no emulator exists; the nightly job needs a test project); names allow letters, digits, '-' and '_' only", OptIn: true},
		{ID: "azure-kv", Category: CategoryManager, Status: Community, Note: "Azure Key Vault; no live suite has passed yet (the emulator cannot reproduce Entra authentication, so the nightly job needs a test vault); Set recovers a soft-deleted secret and names are validated", OptIn: true},
		{ID: "doppler", Category: CategoryManager, Status: Community, Note: "Doppler; cloud only, no live suite has passed yet (the nightly job needs a test config); Delete is checked only against a fake", OptIn: true},
		{ID: "infisical", Category: CategoryManager, Status: Community, Note: "Infisical; no live suite has passed yet (it needs a self-hosted server with Postgres and Redis, and no job runs one); Set updates an existing secret", OptIn: true},
		{ID: "op-connect", Category: CategoryManager, Status: Community, Note: "1Password Connect server; Set updates the existing item and an ambiguous title is an error, but no live suite has passed yet (the nightly job needs a Connect server); the op CLI stays the 1Password path", OptIn: true},
		{ID: "bws", Category: CategoryManager, Status: Community, Note: "Bitwarden Secrets Manager, read-only, machine-account token held by Keylatch; cloud only, no live suite has passed yet (the nightly job needs a test project)", OptIn: true},
	}
}
