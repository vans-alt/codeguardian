#Requires -Version 7.0
<#
.SYNOPSIS
  Deploys CodeGuardian AI to Azure from Windows (PowerShell 7). Safe to re-run.

.DESCRIPTION
  Creates (if missing) every Azure resource from Phase 1, assigns managed-identity
  roles, stores secrets in Key Vault, builds the 9 images with ACR Tasks (Phase 12),
  deploys them to Azure Container Apps (orchestrator external, everything else
  internal), and prints the webhook URL and secrets you need for GitHub.

.EXAMPLE
  .\infra\deploy.ps1
  .\infra\deploy.ps1 -GitHubAppId 123456 -GitHubPrivateKeyPath C:\keys\codeguardian.pem -SkipBuild
  .\infra\deploy.ps1 -GitHubToken ghp_xxx           # PAT instead of a GitHub App
  .\infra\deploy.ps1 -LocalDockerBuild              # if ACR Tasks are not allowed on your subscription
#>
[CmdletBinding()]
param(
  [string]$ResourceGroup = "rg-codeguardian-dev",
  [string]$Location = "centralindia",
  [string]$AoaiLocation = "eastus2",          # a region with quota for your models
  [ValidatePattern('^[a-z][a-z0-9]{1,7}$')][string]$Prefix = "cg",
  [string]$ChatModel = "gpt-5.4-mini",
  [string]$ChatModelVersion = "2026-03-17",
  [string]$ChatSku = "GlobalStandard",
  [int]$ChatCapacity = 30,
  [string]$EmbedModel = "text-embedding-3-small",
  [string]$EmbedModelVersion = "1",
  [string]$EmbedSku = "Standard",
  [int]$EmbedCapacity = 30,
  [string]$GitHubAppId = "",
  [string]$GitHubPrivateKeyPath = "",
  [string]$GitHubToken = "",
  [string]$GitToken = "",                     # read-only token to clone private repos
  [string]$FoundryProjectEndpoint = "",
  [string]$FoundryAgentId = "",
  [switch]$SkipBuild,
  [switch]$LocalDockerBuild
)

$ErrorActionPreference = "Stop"
$Root = Split-Path -Parent $PSScriptRoot
Set-Location $Root
$StateFile = Join-Path $PSScriptRoot ".deploy-state.json"

# ---------------------------------------------------------------- helpers
function Write-Step([string]$Text) { Write-Host "`n==> $Text" -ForegroundColor Cyan }

function Az {
  $out = & az @args
  if ($LASTEXITCODE -ne 0) { throw "az $(($args | Select-Object -First 3) -join ' ') ... failed (exit $LASTEXITCODE)" }
  return $out
}

function AzTry {
  $out = & az @args 2>$null
  if ($LASTEXITCODE -ne 0) { return $null }
  return $out
}

function Invoke-Retry([scriptblock]$Action, [string]$What, [int]$Times = 8, [int]$Delay = 20) {
  for ($i = 1; $i -le $Times; $i++) {
    try { return & $Action }
    catch {
      if ($i -eq $Times) { throw }
      Write-Host "    waiting for Azure ($What), retry $i/$Times ..." -ForegroundColor DarkYellow
      Start-Sleep -Seconds $Delay
    }
  }
}

function New-RandomString([int]$Length = 32) {
  -join ((48..57) + (97..122) | Get-Random -Count $Length | ForEach-Object { [char]$_ })
}

function Grant-Role([string]$ObjectId, [string]$PrincipalType, [string]$Role, [string]$Scope) {
  if (-not $ObjectId) { return }
  $existing = AzTry role assignment list --assignee $ObjectId --role $Role --scope $Scope --query "[0].id" -o tsv
  if ($existing) { return }
  Invoke-Retry -What "role $Role" -Action {
    Az role assignment create --assignee-object-id $ObjectId --assignee-principal-type $PrincipalType `
      --role $Role --scope $Scope -o none
  } | Out-Null
}

function Set-KvSecret([string]$Name, [string]$Value) {
  $tmp = New-TemporaryFile
  try {
    [IO.File]::WriteAllText($tmp.FullName, $Value)
    Invoke-Retry -What "Key Vault secret $Name" -Action {
      Az keyvault secret set --vault-name $script:kv -n $Name --file $tmp.FullName --encoding utf-8 -o none
    } | Out-Null
  } finally { Remove-Item $tmp -Force -ErrorAction SilentlyContinue }
}

function Get-KvSecret([string]$Name) {
  AzTry keyvault secret show --vault-name $script:kv -n $Name --query value -o tsv
}

# ---------------------------------------------------------------- pre-flight
Write-Step "Checking tools and Azure login"
if (-not (Get-Command az -ErrorAction SilentlyContinue)) { throw "Azure CLI not found. Install it: winget install -e --id Microsoft.AzureCLI" }
if ($LocalDockerBuild -and -not (Get-Command docker -ErrorAction SilentlyContinue)) { throw "Docker not found (needed for -LocalDockerBuild)" }
if (-not (AzTry account show --query id -o tsv)) { Az login -o none }
$subId = Az account show --query id -o tsv
$subName = Az account show --query name -o tsv
Write-Host "    subscription: $subName ($subId)"
AzTry config set extension.use_dynamic_install=yes_without_prompt -o none | Out-Null
AzTry extension add --name containerapp --upgrade -o none | Out-Null
foreach ($ns in "Microsoft.App", "Microsoft.OperationalInsights", "Microsoft.Insights", "Microsoft.CognitiveServices",
                "Microsoft.Search", "Microsoft.DocumentDB", "Microsoft.ContainerRegistry", "Microsoft.KeyVault",
                "Microsoft.Storage", "Microsoft.ManagedIdentity") {
  AzTry provider register --namespace $ns -o none | Out-Null
}

# ---------------------------------------------------------------- names and saved state
$state = if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
if (-not $state.suffix) { $state.suffix = (New-RandomString 5) }
$state.prefix = $Prefix
foreach ($k in "GitHubAppId", "FoundryProjectEndpoint", "FoundryAgentId") {
  $v = Get-Variable -Name $k -ValueOnly
  if ($v) { $state[$k] = $v } elseif ($state[$k]) { Set-Variable -Name $k -Value $state[$k] }
}
$s = $state.suffix
$script:acr = "acr$Prefix$s"; $aoai = "aoai-$Prefix-$s"; $search = "srch-$Prefix-$s"; $cosmos = "cosmos-$Prefix-$s"
$storage = "st$Prefix$s"; $script:kv = "kv-$Prefix-$s"; $law = "law-$Prefix"; $appi = "appi-$Prefix"
$cae = "cae-$Prefix"; $identity = "id-$Prefix"
$state | ConvertTo-Json | Set-Content $StateFile
Write-Host "    resource group $ResourceGroup, suffix $s (saved in infra/.deploy-state.json)"

# ---------------------------------------------------------------- Phase 1: Azure foundation
Write-Step "Resource group, monitoring and Container Apps environment"
Az group create -n $ResourceGroup -l $Location -o none
if (-not (AzTry monitor log-analytics workspace show -g $ResourceGroup -n $law --query id -o tsv)) {
  Az monitor log-analytics workspace create -g $ResourceGroup -n $law -l $Location -o none
}
$lawId = Az monitor log-analytics workspace show -g $ResourceGroup -n $law --query id -o tsv
$lawCustomerId = Az monitor log-analytics workspace show -g $ResourceGroup -n $law --query customerId -o tsv
$lawKey = Az monitor log-analytics workspace get-shared-keys -g $ResourceGroup -n $law --query primarySharedKey -o tsv
if (-not (AzTry monitor app-insights component show --app $appi -g $ResourceGroup --query id -o tsv)) {
  Az monitor app-insights component create --app $appi -l $Location -g $ResourceGroup --workspace $lawId --application-type web -o none
}
$appiConn = Az monitor app-insights component show --app $appi -g $ResourceGroup --query connectionString -o tsv
if (-not (AzTry containerapp env show -g $ResourceGroup -n $cae --query id -o tsv)) {
  Az containerapp env create -g $ResourceGroup -n $cae -l $Location --logs-destination log-analytics `
    --logs-workspace-id $lawCustomerId --logs-workspace-key $lawKey -o none
}

Write-Step "Container Registry and managed identity"
if (-not (AzTry acr show -n $acr --query id -o tsv)) { Az acr create -g $ResourceGroup -n $acr --sku Basic -o none }
$acrId = Az acr show -n $acr --query id -o tsv
$acrServer = Az acr show -n $acr --query loginServer -o tsv
if (-not (AzTry identity show -g $ResourceGroup -n $identity --query id -o tsv)) { Az identity create -g $ResourceGroup -n $identity -l $Location -o none }
$idRes = Az identity show -g $ResourceGroup -n $identity --query id -o tsv
$idPrincipal = Az identity show -g $ResourceGroup -n $identity --query principalId -o tsv
$idClient = Az identity show -g $ResourceGroup -n $identity --query clientId -o tsv
$me = AzTry ad signed-in-user show --query id -o tsv
if (-not $me) { Write-Warning "Could not read your user object id; assign data roles to yourself manually for local development." }

Write-Step "Azure OpenAI ($AoaiLocation) and model deployments"
if (-not (AzTry cognitiveservices account show -g $ResourceGroup -n $aoai --query id -o tsv)) {
  Az cognitiveservices account create -g $ResourceGroup -n $aoai -l $AoaiLocation --kind OpenAI --sku S0 --custom-domain $aoai --yes -o none
}
$aoaiId = Az cognitiveservices account show -g $ResourceGroup -n $aoai --query id -o tsv
$aoaiEndpoint = Az cognitiveservices account show -g $ResourceGroup -n $aoai --query properties.endpoint -o tsv
if (-not (AzTry cognitiveservices account deployment show -g $ResourceGroup -n $aoai --deployment-name chat --query name -o tsv)) {
  Az cognitiveservices account deployment create -g $ResourceGroup -n $aoai --deployment-name chat --model-name $ChatModel `
    --model-version $ChatModelVersion --model-format OpenAI --sku-name $ChatSku --sku-capacity $ChatCapacity -o none
}
if (-not (AzTry cognitiveservices account deployment show -g $ResourceGroup -n $aoai --deployment-name embed --query name -o tsv)) {
  Az cognitiveservices account deployment create -g $ResourceGroup -n $aoai --deployment-name embed --model-name $EmbedModel `
    --model-version $EmbedModelVersion --model-format OpenAI --sku-name $EmbedSku --sku-capacity $EmbedCapacity -o none
}

Write-Step "Azure AI Search"
if (-not (AzTry search service show -g $ResourceGroup -n $search --query id -o tsv)) {
  Az search service create -g $ResourceGroup -n $search -l $Location --sku basic --auth-options aadOrApiKey `
    --aad-auth-failure-mode http401WithBearerChallenge -o none
}
$searchId = Az search service show -g $ResourceGroup -n $search --query id -o tsv
$searchEndpoint = "https://$search.search.windows.net"

Write-Step "Cosmos DB (serverless) - this one can take 5-10 minutes the first time"
if (-not (AzTry cosmosdb show -g $ResourceGroup -n $cosmos --query id -o tsv)) {
  Az cosmosdb create -g $ResourceGroup -n $cosmos --locations regionName=$Location failoverPriority=0 isZoneRedundant=False `
    --capabilities EnableServerless -o none
}
$cosmosEndpoint = Az cosmosdb show -g $ResourceGroup -n $cosmos --query documentEndpoint -o tsv
if (-not (AzTry cosmosdb sql database show -g $ResourceGroup -a $cosmos -n codeguardian --query id -o tsv)) {
  Az cosmosdb sql database create -g $ResourceGroup -a $cosmos -n codeguardian -o none
}
foreach ($c in "findings", "feedback", "runs") {
  if (-not (AzTry cosmosdb sql container show -g $ResourceGroup -a $cosmos -d codeguardian -n $c --query id -o tsv)) {
    Az cosmosdb sql container create -g $ResourceGroup -a $cosmos -d codeguardian -n $c -p /repo -o none
  }
}

Write-Step "Storage account for reports"
if (-not (AzTry storage account show -g $ResourceGroup -n $storage --query id -o tsv)) {
  Az storage account create -g $ResourceGroup -n $storage -l $Location --sku Standard_LRS --kind StorageV2 `
    --allow-blob-public-access false --min-tls-version TLS1_2 -o none
}
$storageId = Az storage account show -g $ResourceGroup -n $storage --query id -o tsv
if ((AzTry storage container-rm exists -g $ResourceGroup --storage-account $storage -n reports --query exists -o tsv) -ne "true") {
  Az storage container-rm create -g $ResourceGroup --storage-account $storage -n reports -o none
}

Write-Step "Key Vault"
if (-not (AzTry keyvault show -g $ResourceGroup -n $kv --query id -o tsv)) {
  Az keyvault create -g $ResourceGroup -n $kv -l $Location --enable-rbac-authorization true -o none
}
$kvId = Az keyvault show -g $ResourceGroup -n $kv --query id -o tsv
$kvUri = (Az keyvault show -g $ResourceGroup -n $kv --query properties.vaultUri -o tsv).TrimEnd("/")

Write-Step "Role assignments (managed identity and you)"
Grant-Role $idPrincipal ServicePrincipal "AcrPull" $acrId
Grant-Role $idPrincipal ServicePrincipal "Cognitive Services OpenAI User" $aoaiId
Grant-Role $idPrincipal ServicePrincipal "Search Index Data Reader" $searchId
Grant-Role $idPrincipal ServicePrincipal "Storage Blob Data Contributor" $storageId
Grant-Role $idPrincipal ServicePrincipal "Key Vault Secrets User" $kvId
Grant-Role $me User "Cognitive Services OpenAI User" $aoaiId
Grant-Role $me User "Search Service Contributor" $searchId
Grant-Role $me User "Search Index Data Contributor" $searchId
Grant-Role $me User "Storage Blob Data Contributor" $storageId
Grant-Role $me User "Key Vault Secrets Officer" $kvId
foreach ($p in (@($idPrincipal, $me) | Where-Object { $_ })) {   # Cosmos data plane RBAC (built-in Data Contributor)
  $has = AzTry cosmosdb sql role assignment list -g $ResourceGroup -a $cosmos --query "[?principalId=='$p'].id" -o tsv
  if (-not $has) {
    Invoke-Retry -What "Cosmos data role" -Action {
      Az cosmosdb sql role assignment create -g $ResourceGroup -a $cosmos --role-definition-id 00000000-0000-0000-0000-000000000002 `
        --principal-id $p --scope "/" -o none
    } | Out-Null
  }
}

Write-Step "Secrets in Key Vault (role propagation can take a minute)"
$secretsPresent = @{}
foreach ($name in "webhook-secret", "api-key", "a2a-token") {
  if (-not (Get-KvSecret $name)) { Set-KvSecret $name (New-RandomString 40) }
  $secretsPresent[$name] = $true
}
if ($GitHubToken) { Set-KvSecret "github-token" $GitHubToken }
if ($GitToken) { Set-KvSecret "git-token" $GitToken }
if ($GitHubPrivateKeyPath) {
  if (-not (Test-Path $GitHubPrivateKeyPath)) { throw "Private key not found: $GitHubPrivateKeyPath" }
  Set-KvSecret "github-private-key" (Get-Content $GitHubPrivateKeyPath -Raw)
}
foreach ($name in "github-token", "git-token", "github-private-key") { $secretsPresent[$name] = [bool](Get-KvSecret $name) }

# ---------------------------------------------------------------- Phase 12: images
$apps = @(
  @{ name = "repo-mcp";               df = "mcp_servers/repo_mcp/Dockerfile";               ingress = "internal"; cpu = "0.5"; mem = "1Gi"; max = 3 },
  @{ name = "analysis-mcp";           df = "mcp_servers/analysis_mcp/Dockerfile";           ingress = "internal"; cpu = "2.0"; mem = "4Gi"; max = 3 },
  @{ name = "github-mcp";             df = "mcp_servers/github_mcp/Dockerfile";             ingress = "internal"; cpu = "0.5"; mem = "1Gi"; max = 3 },
  @{ name = "scanner-agent";          df = "services/scanner_agent/Dockerfile";             ingress = "internal"; cpu = "1.0"; mem = "2Gi"; max = 5 },
  @{ name = "validator-agent";        df = "services/validator_agent/Dockerfile";           ingress = "internal"; cpu = "1.0"; mem = "2Gi"; max = 5 },
  @{ name = "report-agent";           df = "services/report_agent/Dockerfile";              ingress = "internal"; cpu = "1.0"; mem = "2Gi"; max = 3 },
  @{ name = "report-validator-agent"; df = "services/report_validator_agent/Dockerfile";    ingress = "internal"; cpu = "0.5"; mem = "1Gi"; max = 3 },
  @{ name = "pr-gate-agent";          df = "services/pr_gate_agent/Dockerfile";             ingress = "internal"; cpu = "0.5"; mem = "1Gi"; max = 3 },
  # one replica: LangGraph checkpoints and webhook de-duplication live in memory
  @{ name = "orchestrator";           df = "services/orchestrator/Dockerfile";              ingress = "external"; cpu = "1.0"; mem = "2Gi"; max = 1 }
)

if ($SkipBuild -and $state.tag) {
  $tag = $state.tag
  Write-Step "Skipping image build, using tag $tag"
} else {
  $sha = $null
  if (Get-Command git -ErrorAction SilentlyContinue) { $sha = (& git rev-parse --short HEAD 2>$null); if ($LASTEXITCODE -ne 0) { $sha = $null } }
  $tag = if ($sha) { "$sha-$(Get-Date -Format yyyyMMddHHmm)" } else { Get-Date -Format yyyyMMddHHmmss }
  if ($LocalDockerBuild) { Az acr login -n $acr | Out-Null }
  foreach ($a in $apps) {
    Write-Step "Building $($a.name):$tag"
    if ($LocalDockerBuild) {
      & docker build --platform linux/amd64 -t "$acrServer/$($a.name):$tag" -f $a.df .
      if ($LASTEXITCODE -ne 0) { throw "docker build failed for $($a.name)" }
      & docker push "$acrServer/$($a.name):$tag"
      if ($LASTEXITCODE -ne 0) { throw "docker push failed for $($a.name)" }
    } else {
      & az acr build -r $acr -t "$($a.name):$tag" -f $a.df --platform linux/amd64 .
      if ($LASTEXITCODE -ne 0) { throw "ACR build failed for $($a.name). If ACR Tasks are blocked on your subscription, re-run with -LocalDockerBuild" }
    }
  }
  $state.tag = $tag
  $state | ConvertTo-Json | Set-Content $StateFile
}

# ---------------------------------------------------------------- Phase 12: Container Apps
$common = @(
  "AZURE_CLIENT_ID=$idClient", "AOAI_ENDPOINT=$aoaiEndpoint", "AOAI_API_VERSION=2025-04-01-preview", "CHAT_TEMPERATURE=none", "CHAT_REASONING_EFFORT=low",
  "CHAT_DEPLOYMENT=chat", "EMBED_DEPLOYMENT=embed", "EMBED_DIMENSIONS=1536",
  "SEARCH_ENDPOINT=$searchEndpoint", "SEARCH_INDEX=security-knowledge",
  "COSMOS_ENDPOINT=$cosmosEndpoint", "COSMOS_DB=codeguardian",
  "BLOB_ACCOUNT_URL=https://$storage.blob.core.windows.net", "REPORT_CONTAINER=reports",
  "REPO_MCP_URL=http://repo-mcp/mcp", "ANALYSIS_MCP_URL=http://analysis-mcp/mcp", "GITHUB_MCP_URL=http://github-mcp/mcp",
  "SCANNER_A2A_URL=http://scanner-agent", "VALIDATOR_A2A_URL=http://validator-agent", "REPORT_A2A_URL=http://report-agent",
  "REPORT_VALIDATOR_A2A_URL=http://report-validator-agent", "PRGATE_A2A_URL=http://pr-gate-agent",
  "A2A_SHARED_TOKEN=secretref:a2a-token", "APPLICATIONINSIGHTS_CONNECTION_STRING=$appiConn",
  "PORT=8000", "WORK_DIR=/work", "LOCAL_DATA_DIR=/data", "SCAN_TIMEOUT_SECONDS=900", "A2A_TIMEOUT_SECONDS=230"
)

function Get-AppSecrets([string]$Name) {
  $names = @("a2a-token")
  switch ($Name) {
    { $_ -in "repo-mcp", "analysis-mcp" } { if ($secretsPresent["git-token"]) { $names += "git-token" } elseif ($secretsPresent["github-token"]) { $names += "github-token" } }
    "github-mcp" { foreach ($n in "github-private-key", "github-token") { if ($secretsPresent[$n]) { $names += $n } } }
    "orchestrator" { $names += "webhook-secret", "api-key" }
  }
  return $names
}

function Get-AppEnv([string]$Name, [string]$PublicUrl) {
  $vars = @() + $common
  switch ($Name) {
    { $_ -in "repo-mcp", "analysis-mcp" } {
      if ($secretsPresent["git-token"]) { $vars += "GIT_TOKEN=secretref:git-token" }
      elseif ($secretsPresent["github-token"]) { $vars += "GIT_TOKEN=secretref:github-token" }
    }
    "github-mcp" {
      if ($secretsPresent["github-private-key"] -and $GitHubAppId) { $vars += "GITHUB_APP_ID=$GitHubAppId", "GITHUB_PRIVATE_KEY=secretref:github-private-key" }
      if ($secretsPresent["github-token"]) { $vars += "GITHUB_TOKEN=secretref:github-token" }
    }
    "report-validator-agent" {
      if ($FoundryProjectEndpoint -and $FoundryAgentId) { $vars += "FOUNDRY_PROJECT_ENDPOINT=$FoundryProjectEndpoint", "FOUNDRY_AGENT_ID=$FoundryAgentId" }
    }
    "orchestrator" { $vars += "WEBHOOK_SECRET=secretref:webhook-secret", "API_KEY=secretref:api-key", "PUBLIC_BASE_URL=$PublicUrl", "HUMAN_REVIEW_ENABLED=true" }
  }
  return $vars
}

foreach ($a in $apps) {
  Write-Step "Deploying container app $($a.name)"
  $image = "$acrServer/$($a.name):$tag"
  if (-not (AzTry containerapp show -g $ResourceGroup -n $a.name --query id -o tsv)) {
    $create = @("containerapp", "create", "-g", $ResourceGroup, "-n", $a.name, "--environment", $cae, "--image", $image,
      "--registry-server", $acrServer, "--registry-identity", $idRes, "--user-assigned", $idRes,
      "--target-port", "8000", "--ingress", $a.ingress, "--min-replicas", "1", "--max-replicas", "$($a.max)",
      "--cpu", $a.cpu, "--memory", $a.mem, "--env-vars", "PORT=8000", "-o", "none")
    if ($a.ingress -eq "internal") { $create += @("--allow-insecure", "true") }
    Invoke-Retry -What "create $($a.name)" -Times 4 -Action { Az @create } | Out-Null
  }
  $secretArgs = Get-AppSecrets $a.name | ForEach-Object { "$_=keyvaultref:$kvUri/secrets/$_,identityref:$idRes" }
  Invoke-Retry -What "Key Vault references for $($a.name)" -Action {
    Az containerapp secret set -g $ResourceGroup -n $a.name --secrets @secretArgs -o none
  } | Out-Null
  $fqdn = Az containerapp show -g $ResourceGroup -n $a.name --query properties.configuration.ingress.fqdn -o tsv
  $envArgs = Get-AppEnv $a.name "https://$fqdn"
  Az containerapp update -g $ResourceGroup -n $a.name --image $image --set-env-vars @envArgs -o none
}

# ---------------------------------------------------------------- outputs
$orchFqdn = Az containerapp show -g $ResourceGroup -n orchestrator --query properties.configuration.ingress.fqdn -o tsv
$webhookSecret = Get-KvSecret "webhook-secret"
$apiKey = Get-KvSecret "api-key"
@"
# Written by infra/deploy.ps1 - endpoints of your Azure deployment (no secrets).
# Copy the lines you need into .env for local work (RAG ingestion, local_scan with Azure services).
AOAI_ENDPOINT=$aoaiEndpoint
CHAT_DEPLOYMENT=chat
EMBED_DEPLOYMENT=embed
SEARCH_ENDPOINT=$searchEndpoint
SEARCH_INDEX=security-knowledge
COSMOS_ENDPOINT=$cosmosEndpoint
COSMOS_DB=codeguardian
BLOB_ACCOUNT_URL=https://$storage.blob.core.windows.net
REPORT_CONTAINER=reports
PUBLIC_BASE_URL=https://$orchFqdn
"@ | Set-Content (Join-Path $Root ".env.azure")

Write-Host "`n======================== CodeGuardian AI is deployed ========================" -ForegroundColor Green
Write-Host "Orchestrator API : https://$orchFqdn   (docs: https://$orchFqdn/docs)"
Write-Host "Webhook URL      : https://$orchFqdn/webhooks/github"
Write-Host "Webhook secret   : $webhookSecret"
Write-Host "API key (X-API-Key header): $apiKey"
Write-Host "Image tag        : $tag"
Write-Host "Endpoints for local work written to .env.azure"
if (-not $secretsPresent["github-private-key"] -and -not $secretsPresent["github-token"]) {
  Write-Host "`nNEXT: create the GitHub App with the webhook URL and secret above, then run:" -ForegroundColor Yellow
  Write-Host "  .\infra\deploy.ps1 -SkipBuild -GitHubAppId <id> -GitHubPrivateKeyPath <path-to.pem>"
}
Write-Host "NEXT: load the knowledge base:  python -m rag.ingest   (after copying .env.azure into .env)"
