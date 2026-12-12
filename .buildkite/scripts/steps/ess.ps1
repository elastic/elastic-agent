# Default cluster.max_shards_per_node for the CI stack. Elasticsearch's default is
# 1000 per data node, which the oblt-cli stack (3 data nodes) exhausts when many
# integration test jobs share one stack. Keep in sync with ess_oblt-cli.sh.
$script:EssMaxShardsPerNode = if ($Env:ESS_MAX_SHARDS_PER_NODE) { [int]$Env:ESS_MAX_SHARDS_PER_NODE } else { 2000 }

# FIPS runs publish their shared cluster metadata under the "fips." prefix.
function Get-Ess-Metadata-Prefix {
  if ($Env:FIPS -eq "true") { return "fips." }
  return ""
}

function ess_up {
  param (
      [string]$StackVersion,
      [string]$StackBuildId
  )

  Write-Output "~~~ Starting ESS Stack"

  if (-not $StackVersion) {
      Write-Error "Error: Specify stack version: ess_up [stack_version] [stack_build_id]"
      return 1
  }

  # Write parameters to a JSON file and pass via --parameters-file.
  # Windows PowerShell 5.1 mangles native-command arguments that contain
  # embedded double quotes (even when passed as a separate argument), so
  # the inline --parameters form produced "invalid character 'G'" errors
  # from oblt-cli. A file bypasses PS arg marshalling entirely.
  $paramsPath      = Join-Path $PWD "params.json"
  $clusterInfoPath = Join-Path $PWD "cluster-info.json"
  $params = @{
      StackVersion  = $StackVersion
  }

  if ($Env:INTEGRATION_SERVER_DOCKER_IMAGE) {
      $params.ElasticAgentDockerImage = $Env:INTEGRATION_SERVER_DOCKER_IMAGE
  }

<<<<<<< HEAD
  # Snapshot stacks need explicit image tags. Released stacks can be created
  # from StackVersion alone until the next snapshot build is available.
  if ($StackBuildId) {
      $params.ElasticsearchDockerImage = "docker.elastic.co/cloud-release/elasticsearch-cloud-ess:$StackBuildId"
      $params.KibanaDockerImage = "docker.elastic.co/cloud-release/kibana-cloud:$StackBuildId"
=======
  # FIPS runs on FedRAMP Staging (frs). Only the generic `ess` template is
  # supported there, and FRS only offers plain stack versions, so the
  # StackBuildId pinning of ess-ea-it-build-id isn't available.
  # See https://github.com/elastic/observability-test-environments/blob/main/docs/kb/create-ech-cluster-on-frs.md
  $isFips = $Env:FIPS -eq "true"
  if ($isFips) {
      $template = "ess"
      $clusterPrefix = "frs"
      # Creating a cluster on FRS takes about 20 minutes.
      $waitMinutes = 40
      $params.Target = "frs"
  } else {
      $template = "ess-ea-it-build-id"
      $clusterPrefix = "hosted"
      $waitMinutes = 20
      # Snapshot stacks need explicit image tags. Released stacks can be created
      # from StackVersion alone until the next snapshot build is available.
      if ($StackBuildId) {
          $params.StackBuildId = "$StackBuildId"
      }
>>>>>>> a7522fa (ci: run FIPS integration tests with oblt-cli on FRS (#18125))
  }

  $params | ConvertTo-Json -Compress | Set-Content -Path $paramsPath -Encoding ASCII

  try {
    # --output-file must be an absolute path; oblt-cli resolves relative
    # paths against its own config dir (~/.oblt-cli), not CWD.
    & oblt-cli cluster create custom `
<<<<<<< HEAD
        --template ess-ea-it `
        --cluster-name-prefix hosted `
=======
        --template $template `
        --cluster-name-prefix $clusterPrefix `
>>>>>>> a7522fa (ci: run FIPS integration tests with oblt-cli on FRS (#18125))
        --parameters-file $paramsPath `
        --output-file $clusterInfoPath `
        --parameter "ExpireInHours=4" `
        --output-file $clusterInfoPath `
        --wait $waitMinutes
  } finally {
    Remove-Item -Path $paramsPath -Force -ErrorAction SilentlyContinue
  }
  if ($LASTEXITCODE -ne 0) {
      Write-Error "Error: oblt-cli cluster create custom failed (exit=$LASTEXITCODE)"
      return 1
  }

  if (-not (Test-Path $clusterInfoPath)) {
      Write-Error "Error: cluster-info.json was not created by oblt-cli at $clusterInfoPath"
      return 1
  }

  $ClusterName = (Get-Content -Path $clusterInfoPath | ConvertFrom-Json).ClusterName
  if (-not $ClusterName) {
      Write-Error "Error: Failed to retrieve cluster name from cluster-info.json"
      return 1
  }

  # NOTE: the shared `cluster-name` meta-data is only written by the shared
  # ess_start_* wrapper. Per-step retries must not overwrite it, otherwise the
  # global cleanup step would destroy the retry's cluster and leak the shared
  # one. `ess_load_secrets` and `ess_down` read the local cluster-info.json
  # first, so the retry path doesn't need meta-data.

  # However, store retry cluster names in a separate metadata key so they can
  # be cleaned up by a dedicated cleanup step if the finally block fails (e.g., timeout)
  if ($Env:BUILDKITE_RETRY_COUNT -and $Env:BUILDKITE_RETRY_COUNT -gt 0) {
      $MetadataPrefix = Get-Ess-Metadata-Prefix
      $retryKey = "${MetadataPrefix}retry-cluster-$($Env:BUILDKITE_STEP_ID)-$($Env:BUILDKITE_RETRY_COUNT)"
      Write-Output "Storing retry cluster name in metadata: $retryKey = $ClusterName"
      & buildkite-agent meta-data set $retryKey $ClusterName
  }

  $rc = ess_load_secrets
  if ($rc -ne 0) {
      Write-Error "Error: ess_load_secrets failed (exit=$rc)"
      return $rc
  }

  ess_raise_shard_limit
}

# The oblt-cli template can't set Elasticsearch settings, so raise the shard limit
# through the cluster settings API once the stack is up. Needs the variables set
# by ess_load_secrets. A failure is only a warning: the stack is still usable,
# tests just have less shard headroom.
function ess_raise_shard_limit {
  Write-Host "~~~ Setting cluster.max_shards_per_node to $script:EssMaxShardsPerNode"

  if (-not $Env:ELASTICSEARCH_HOST -or -not $Env:ELASTICSEARCH_USERNAME -or -not $Env:ELASTICSEARCH_PASSWORD) {
      Write-Warning "Elasticsearch credentials are not loaded, leaving cluster.max_shards_per_node at its default"
      return
  }

  $esUrl = $Env:ELASTICSEARCH_HOST
  if ($esUrl -notmatch '^https?://') {
      $esUrl = "https://$esUrl"
  }
  $token = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes("$($Env:ELASTICSEARCH_USERNAME):$($Env:ELASTICSEARCH_PASSWORD)"))
  $body = @{ persistent = @{ "cluster.max_shards_per_node" = $script:EssMaxShardsPerNode } } | ConvertTo-Json -Compress

  try {
      Retry-Command -ScriptBlock {
          Invoke-RestMethod -Method Put -Uri "$esUrl/_cluster/settings" `
              -Headers @{ Authorization = "Basic $token" } `
              -ContentType "application/json" -Body $body -TimeoutSec 30 | Out-Null
      }
  } catch {
      Write-Warning "Failed to set cluster.max_shards_per_node, tests may hit the default shard limit: $($_.Exception.Message)"
  }
}

function ess_down {
  Write-Output "~~~ Tearing down the ESS Stack"
  try {
    # Prefer the local cluster-info.json from this step's own ess_up,
    # so we don't destroy a cluster created by a parallel step.
    $ClusterName = $null
    $clusterInfoPath = Join-Path $PWD "cluster-info.json"
    if (Test-Path $clusterInfoPath) {
      $ClusterName = (Get-Content -Path $clusterInfoPath | ConvertFrom-Json).ClusterName
    }
    if (-not $ClusterName) {
      $ClusterName = & buildkite-agent meta-data get "$(Get-Ess-Metadata-Prefix)cluster-name" 2>$null
    }
    if (-not $ClusterName) {
      Write-Output "No cluster-name found; nothing to destroy."
      return
    }
    & oblt-cli cluster destroy --cluster-name "$ClusterName" --force
    if ($LASTEXITCODE -ne 0) {
      Write-Warning "Failed to destroy cluster '$ClusterName' (exit=$LASTEXITCODE) - ephemeral cluster will auto-expire."
    }
  } catch {
    Write-Warning "Error during ess_down: $_ - ephemeral cluster will auto-expire."
  }
}

function ess_load_secrets {
  # Use Write-Host for informational output so callers that capture the return
  # value (e.g. `$rc = ess_load_secrets`) get a scalar exit code, not an array
  # of strings from the output stream.
  Write-Host "~~~ Loading ESS Stack secrets"

  # Prefer the local cluster-info.json from this step's own ess_up,
  # so we don't read secrets from a cluster created by a parallel step.
  $ClusterName = $null
  $clusterInfoPath = Join-Path $PWD "cluster-info.json"
  if (Test-Path $clusterInfoPath) {
    $ClusterName = (Get-Content -Path $clusterInfoPath | ConvertFrom-Json).ClusterName
  }
  if (-not $ClusterName) {
    $ClusterName = & buildkite-agent meta-data get "$(Get-Ess-Metadata-Prefix)cluster-name" 2>$null
  }
  if (-not $ClusterName) {
    Write-Error "Error: no cluster-name available (neither cluster-info.json nor meta-data); cannot load secrets."
    return 1
  }

  # --output-file must be absolute (oblt-cli resolves relative paths against
  # its own config dir). Pipe stdout to Out-Host so it's visible in logs but
  # doesn't pollute the function's return value captured by `$rc =
  # ess_load_secrets` in the caller.
  $envFile = Join-Path $PWD "secrets.env"
  & oblt-cli cluster secrets env --cluster-name $ClusterName --output-file $envFile | Out-Host
  if ($LASTEXITCODE -ne 0) {
    Write-Error "Error: oblt-cli cluster secrets env failed (exit=$LASTEXITCODE)"
    return 1
  }

  if (-not (Test-Path $envFile)) {
      Write-Error "secrets.env file not found at $envFile"
      return 1
  }

  Get-Content $envFile | ForEach-Object {
      if ($_ -match '^export\s+(.+?)=(.+)$') {
          $name = $matches[1].Trim()
          $value = $matches[2].Trim('"', "'", ' ')
          [System.Environment]::SetEnvironmentVariable($name, $value)
          Write-Host "Set environment variable: $name"
      } elseif ($_ -match '^(.+?)=(.+)$') {
          $name = $matches[1].Trim()
          $value = $matches[2].Trim('"', "'", ' ')
          [System.Environment]::SetEnvironmentVariable($name, $value)
          Write-Host "Set environment variable: $name"
      }
  }
  Write-Host "Environment variables loaded successfully from $envFile"
  Remove-Item -Path $envFile -Force -ErrorAction Stop
  return 0
}

function Retry-Command {
  param (
      [scriptblock]$ScriptBlock,
      [int]$MaxRetries = 3,
      [int]$DelaySeconds = 5
  )

  $lastError = $null

  for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
      try {
        $result = & $ScriptBlock
        return $result
      }
      catch {
          $lastError = $_
          Write-Warning "Attempt $attempt failed: $($_.Exception.Message)"
          Write-Warning "Retrying in $DelaySeconds seconds..."
          Start-Sleep -Seconds $DelaySeconds
      }
  }

  Write-Error "All $MaxRetries attempts failed. Original error: $($lastError.Exception.Message)"
  throw $lastError.Exception
}

function Get-Ess-Stack {
  param (
      [string]$StackVersion,
      [string]$StackBuildId
  )

  if ($Env:BUILDKITE_RETRY_COUNT -gt 0 -and $Env:BUILDKITE_RETRY_TYPE -eq "automatic") {
      Write-Output "Automatic retry: reusing the existing ESS stack"
  } elseif ($Env:BUILDKITE_RETRY_COUNT -gt 0) {
      Write-Output "The step is manually retried, starting the ESS stack again"
      ess_up $StackVersion $StackBuildId
  }
}
