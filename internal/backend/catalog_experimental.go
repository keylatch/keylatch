//go:build experimental

package backend

// notInRelease is empty in an experimental build, which contains every backend.
var notInRelease = map[string]string{}

func init() {
	for name, canonical := range map[string]string{
		"gcp-sm":         "gcp-sm",
		"gcpsm":          "gcp-sm",
		"azure-kv":       "azure-kv",
		"azurekv":        "azure-kv",
		"azure-keyvault": "azure-kv",
		"doppler":        "doppler",
		"infisical":      "infisical",
		"op-connect":     "op-connect",
		"opconnect":      "op-connect",
		"bws":            "bws",
	} {
		canonicalBackends[name] = canonical
	}
}
