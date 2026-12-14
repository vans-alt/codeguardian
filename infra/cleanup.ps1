#Requires -Version 7.0
<#
.SYNOPSIS
  Stop or delete the CodeGuardian AI deployment to control cost (Phase 14).

.EXAMPLE
  .\infra\cleanup.ps1 -StopOnly     # scale every app to zero replicas (keeps everything)
  .\infra\cleanup.ps1 -Start        # back to one replica
  .\infra\cleanup.ps1               # delete the resource group and purge soft-deleted resources
#>
param(
  [string]$ResourceGroup = "rg-codeguardian-dev",
  [string]$AoaiLocation = "eastus2",
  [switch]$StopOnly,
  [switch]$Start
)
$ErrorActionPreference = "Stop"
$StateFile = Join-Path $PSScriptRoot ".deploy-state.json"
$apps = "orchestrator", "scanner-agent", "validator-agent", "report-agent", "report-validator-agent", "pr-gate-agent",
        "repo-mcp", "analysis-mcp", "github-mcp"

if ($StopOnly -or $Start) {
  $min = if ($Start) { "1" } else { "0" }
  foreach ($a in $apps) {
    Write-Host "min replicas $min -> $a"
    & az containerapp update -g $ResourceGroup -n $a --min-replicas $min -o none
  }
  return
}

$answer = Read-Host "Delete resource group '$ResourceGroup' and everything in it? Type yes"
if ($answer -ne "yes") { Write-Host "Cancelled."; return }
$state = if (Test-Path $StateFile) { Get-Content $StateFile -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
& az group delete -n $ResourceGroup --yes
if ($state.suffix) {
  $prefix = if ($state.prefix) { $state.prefix } else { "cg" }
  Write-Host "Purging soft-deleted Key Vault and Azure OpenAI so the names can be reused..."
  & az keyvault purge -n "kv-$prefix-$($state.suffix)" 2>$null
  & az cognitiveservices account purge -g $ResourceGroup -n "aoai-$prefix-$($state.suffix)" -l $AoaiLocation 2>$null
  Remove-Item $StateFile -Force
}
Write-Host "Done."
