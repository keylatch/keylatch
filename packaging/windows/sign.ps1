# packaging/windows/sign.ps1 — Authenticode signing hook for the Tauri build.
#
# Tauri calls this as bundle.windows.signCommand for every binary it signs:
# the app executable, the keylatchd sidecar, the NSIS uninstaller and the
# installer. The release workflow adds that hook through a --config overlay,
# so local builds stay unsigned.
#
# Signing uses Azure Artifact Signing (formerly Trusted Signing). The key
# stays in Microsoft's HSM and no long-lived credential exists in CI: each
# call exchanges a fresh GitHub OIDC token for an Entra token through a
# federated credential, because a Tauri build signs files minutes apart and
# the GitHub token is short-lived.
#
# Environment (set by .github/workflows/desktop-installers.yml):
#   AZURE_CLIENT_ID, AZURE_TENANT_ID        Entra app with a federated credential
#   AZURE_SIGNING_ENDPOINT                  e.g. https://weu.codesigning.azure.net/
#   AZURE_SIGNING_ACCOUNT                   Artifact Signing account name
#   AZURE_SIGNING_PROFILE                   certificate profile name
#   KEYLATCH_SIGNING_DLIB                   path to Azure.CodeSigning.Dlib.dll
#   ACTIONS_ID_TOKEN_REQUEST_URL/_TOKEN     provided by GitHub (id-token: write)
#
# Usage: pwsh -NoProfile -File packaging/windows/sign.ps1 <file>
param([Parameter(Mandatory = $true)][string]$Path)

$ErrorActionPreference = 'Stop'

foreach ($name in 'AZURE_CLIENT_ID', 'AZURE_TENANT_ID', 'AZURE_SIGNING_ENDPOINT', 'AZURE_SIGNING_ACCOUNT',
  'AZURE_SIGNING_PROFILE', 'KEYLATCH_SIGNING_DLIB', 'ACTIONS_ID_TOKEN_REQUEST_URL', 'ACTIONS_ID_TOKEN_REQUEST_TOKEN') {
  if (-not [Environment]::GetEnvironmentVariable($name)) { throw "sign.ps1: $name is not set" }
}
if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { throw "sign.ps1: no such file: $Path" }

$oidc = Invoke-RestMethod -Headers @{ Authorization = "Bearer $env:ACTIONS_ID_TOKEN_REQUEST_TOKEN" } `
  -Uri "$($env:ACTIONS_ID_TOKEN_REQUEST_URL)&audience=api://AzureADTokenExchange"
az login --service-principal --username $env:AZURE_CLIENT_ID --tenant $env:AZURE_TENANT_ID `
  --federated-token $oidc.value --allow-no-subscriptions --output none
if ($LASTEXITCODE -ne 0) { throw 'sign.ps1: az login with the federated token failed' }

# The dlib authenticates with DefaultAzureCredential; keep it on the Azure CLI
# login above and off the runner's managed identity endpoint.
$metadata = Join-Path $env:RUNNER_TEMP 'artifact-signing-metadata.json'
@{
  Endpoint               = $env:AZURE_SIGNING_ENDPOINT
  CodeSigningAccountName = $env:AZURE_SIGNING_ACCOUNT
  CertificateProfileName = $env:AZURE_SIGNING_PROFILE
  ExcludeCredentials     = @('ManagedIdentityCredential', 'EnvironmentCredential', 'WorkloadIdentityCredential')
} | ConvertTo-Json | Set-Content -LiteralPath $metadata -Encoding utf8

$signtool = Get-ChildItem 'C:\Program Files (x86)\Windows Kits\10\bin\*\x64\signtool.exe' |
  Sort-Object { [version]$_.Directory.Parent.Name } -Descending | Select-Object -First 1
if (-not $signtool) { throw 'sign.ps1: signtool.exe not found in the Windows SDK' }

& $signtool.FullName sign /v /fd SHA256 /tr 'http://timestamp.acs.microsoft.com' /td SHA256 `
  /dlib $env:KEYLATCH_SIGNING_DLIB /dmdf $metadata $Path
if ($LASTEXITCODE -ne 0) { throw "sign.ps1: signing $Path failed" }

& $signtool.FullName verify /pa /tw $Path
if ($LASTEXITCODE -ne 0) { throw "sign.ps1: $Path does not verify after signing" }
