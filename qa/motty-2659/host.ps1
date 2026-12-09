$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -or $env:QA_RUNNER_ENV -ne 'github-hosted' -or $env:RUNNER_OS -ne 'Windows') {
    throw 'This fixture requires a disposable GitHub-hosted Windows runner.'
}
$os = Get-CimInstance Win32_OperatingSystem
[ordered]@{
    os = $os.Caption
    build = $os.BuildNumber
    runnerArch = $env:RUNNER_ARCH
    installerArch = 'amd64'
    uac = Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' |
        Select-Object EnableLUA, EnableInstallerDetection, ConsentPromptBehaviorUser, ConsentPromptBehaviorAdmin, FilterAdministratorToken
} | ConvertTo-Json -Depth 3

$id = [guid]::NewGuid().ToString('N').Substring(0, 10)
# Each matrix case gets a fresh VM. Keep the absolute user/helper paths equal.
$testName = 'motqa2659'
$mode = $env:QA_MODE
if ($mode -notin @('original','sidecar','sdk','candidate')) { throw "Unknown fixture mode: $mode" }
$stage = Join-Path $env:ProgramData "motty-2659-$id"
$folder = New-Item -ItemType Directory -Path $stage
$account = $null
try {
    # This password is confined to the process and never leaves the runner.
    $secret = ConvertTo-SecureString ("Q!7a" + [guid]::NewGuid().ToString('N')) -AsPlainText -Force
    $account = New-LocalUser -Name $testName -Password $secret -Description 'Disposable Motty CI probe'
    $sid = $account.SID.Value
    $users = Get-LocalGroup -SID 'S-1-5-32-545'
    if ($sid -notin (Get-LocalGroupMember -Group $users).SID.Value) {
        Add-LocalGroupMember -Group $users -Member $account
    }
    $admins = Get-LocalGroup -SID 'S-1-5-32-544'
    if ($sid -in (Get-LocalGroupMember -Group $admins).SID.Value) { throw 'Unexpected administrator membership.' }
    & icacls.exe $stage /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' "*${sid}:(OI)(CI)RX" | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot restrict fixture ACL.' }
    $results = (New-Item -ItemType Directory -Path (Join-Path $stage 'results')).FullName
    & icacls.exe $results /grant:r "*${sid}:(OI)(CI)M" | Out-Null
    if ($LASTEXITCODE) { throw 'Cannot grant access to the result directory.' }
    foreach ($file in 'probe.exe','standard.ps1','asInvoker.manifest') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot $file) -Destination $stage }
    if ($mode -eq 'candidate') { Copy-Item -LiteralPath (Join-Path $PSScriptRoot 'expected.manifest') -Destination $stage }

    $pins = @{
        '0.4.64' = '7d54583c291e3ad39fb9fe4fb2d01c3db38e5a6a7eb1efcc2fccf98237dabed1'
        '0.4.69' = 'a169e76ff1de2d690793cf1d8a93589c636d8766110e51151933e52221f88809'
    }
    foreach ($v in $pins.Keys) {
        $name = "motty-$v-windows-amd64-setup.exe"
        $url = "https://github.com/t8y2/motty/releases/download/v$v/$name"
        $release = Invoke-RestMethod "https://api.github.com/repos/t8y2/motty/releases/tags/v$v"
        $asset = @($release.assets | Where-Object name -eq $name)
        if ($release.tag_name -cne "v$v" -or $asset.Count -ne 1 -or $asset[0].browser_download_url -cne $url -or $asset[0].digest -cne "sha256:$($pins[$v])") {
            throw "Unexpected release metadata for v$v."
        }
        $path = Join-Path $stage $name
        Invoke-WebRequest $url -OutFile $path
        if ((Get-FileHash -LiteralPath $path).Hash -ne $pins[$v]) { throw "SHA-256 mismatch for $name." }
        Write-Host "$name SHA-256 $($pins[$v])"
    }

    # Load the real per-user registry hive with secondary logon. Do not copy
    # the workflow's environment or wait on the installer's relaunched GUI.
    $credential = [pscredential]::new("$env:COMPUTERNAME\$testName", $secret)
    $shell = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
    $childArgs = '-NoLogo -NoProfile -NonInteractive -File "{0}\standard.ps1" -ExpectedSid "{1}" -ExpectedUser "{2}" -Mode {3}' -f $stage,$sid,$testName,$mode
    try {
        $child = Start-Process -FilePath $shell -ArgumentList $childArgs -WorkingDirectory $stage -WindowStyle Hidden -Credential $credential -LoadUserProfile -UseNewEnvironment -PassThru
    } catch {
        $err = $_.Exception
        Write-Host 'INCONCLUSIVE_STAGE=secondary logon'
        while ($err) {
            if ($err -is [ComponentModel.Win32Exception]) { Write-Host "Win32Error=$($err.NativeErrorCode)"; break }
            $err = $err.InnerException
        }
        throw
    }
    if (!$child.WaitForExit(300000)) { $child.Kill(); throw 'Timed out running the standard-user process.' }
    $report = Join-Path $results 'report.txt'
    if (!(Test-Path -LiteralPath $report)) { throw "Standard-user process produced no report (exit $($child.ExitCode))." }
    Get-Content -LiteralPath $report
    if ($child.ExitCode) { throw "Standard-user fixture failed or was inconclusive (exit $($child.ExitCode))." }
} finally {
    if ($account) { Remove-LocalUser -SID $account.SID }
    # The hosted VM disposes the temporary profile and binary cache with the job.
}
