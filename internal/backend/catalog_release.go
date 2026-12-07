//go:build !experimental

package backend

// notInRelease maps the names of backends that only an experimental build
// contains to their canonical name. They still resolve so that every gate
// refuses them with NotInReleaseError instead of "unknown backend".
var notInRelease = map[string]string{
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
}
