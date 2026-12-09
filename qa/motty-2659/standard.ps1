param([Parameter(Mandatory)][string]$ExpectedSid, [Parameter(Mandatory)][string]$ExpectedUser,
      [Parameter(Mandatory)][ValidateSet('original','sidecar','sdk','candidate')][string]$Mode)
$ErrorActionPreference = 'Stop'
$report = Join-Path $PSScriptRoot 'results\report.txt'
function Record([string]$line) { Add-Content -LiteralPath $report -Value $line -Encoding UTF8 }
function Direct([string]$path, [string]$arguments, [bool]$pipes = $false) {
    $si = New-Object System.Diagnostics.ProcessStartInfo
    $si.FileName = $path
    $si.Arguments = $arguments
    $si.UseShellExecute = $false
    $si.RedirectStandardInput = $pipes
    $si.RedirectStandardOutput = $pipes
    return [Diagnostics.Process]::Start($si)
}
function Await-Exit($process, [int]$ms) {
    if (!$process.WaitForExit($ms)) { $process.Kill(); throw "Timeout, pid=$($process.Id)" }
    return $process.ExitCode
}
function Installed([string]$expectedVersion) {
    $key = $hkcu.OpenSubKey('Software\Microsoft\Windows\CurrentVersion\Uninstall\dev.motty.app')
    if (!$key) { throw 'Missing per-user uninstall key.' }
    try {
        $where = [string]$key.GetValue('InstallLocation')
        $version = [string]$key.GetValue('DisplayVersion')
    } finally { $key.Dispose() }
    if ($version -cne $expectedVersion -or $where.TrimEnd('\') -ine $root) {
        throw "Unexpected per-user installation: '$where', version '$version' (expected $expectedVersion)."
    }
    $stream = [IO.File]::OpenRead($exe)
    $pe = [IO.BinaryReader]::new($stream)
    try {
        $stream.Position = 0x3c
        $stream.Position = $pe.ReadInt32()
        if ($pe.ReadUInt32() -ne 0x4550 -or $pe.ReadUInt16() -ne 0x8664) { throw 'Expected an AMD64 PE image.' }
    } finally { $pe.Dispose() }
    $sha = (Get-FileHash -LiteralPath $exe).Hash
    Record "displayVersion=$version PE=AMD64 file=$exe sha256=$sha"
    return $sha
}
function Check-NewInstall {
    $newSHA = Installed '0.4.69'
    if ($oldSHA -eq $newSHA) { throw 'Installed file contents did not change.' }
    if ($newSHA -ne '386167440E6D470775CA8F661D8ED198C23F6E9D1BE19D823BD271A62CA7DE4E') { throw 'Unexpected v0.4.69 installed executable.' }
}

$phase = 'validate identity'
try {
    Record "mode=$Mode"
    $identity = [Security.Principal.WindowsIdentity]::GetCurrent()
    $userSid = $identity.User.Value
    $groups = @($identity.Groups | ForEach-Object Value)
    $admin = ([Security.Principal.WindowsPrincipal]::new($identity)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Record "actualSid=$userSid expectedSid=$ExpectedSid usersGroup=$('S-1-5-32-545' -in $groups) adminGroup=$('S-1-5-32-544' -in $groups) adminRole=$admin"
    if ($userSid -ne $ExpectedSid -or 'S-1-5-32-545' -notin $groups -or 'S-1-5-32-544' -in $groups -or $admin) { throw 'Invalid standard-user token.' }
    $il = (& "$env:SystemRoot\System32\whoami.exe" /groups /fo csv /nh) -match 'S-1-16-\d+'
    if (!($il -match 'S-1-16-8192\b')) { throw 'Cannot confirm medium integrity.' }
    Record 'integrity=S-1-16-8192'
    $profilePath = (Get-ItemProperty -LiteralPath "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$userSid").ProfileImagePath
    if ((Split-Path $profilePath -Leaf) -ine $ExpectedUser) { throw 'Unexpected new user profile.' }
    $env:USERPROFILE = $profilePath
    $env:APPDATA = [Environment]::GetFolderPath('ApplicationData')
    $env:LOCALAPPDATA = [Environment]::GetFolderPath('LocalApplicationData')
    if ($env:APPDATA -ine "$profilePath\AppData\Roaming" -or $env:LOCALAPPDATA -ine "$profilePath\AppData\Local") { throw 'Profile folders do not belong to the test account.' }
    $env:TEMP = $env:TMP = "$env:LOCALAPPDATA\Temp"
    [IO.Directory]::CreateDirectory($env:TEMP) | Out-Null
    $env:USERNAME = $ExpectedUser
    $root = Join-Path $env:LOCALAPPDATA 'Programs\Motty'
    $exe = Join-Path $root 'motty.exe'
    $updates = Join-Path $env:APPDATA 'motty\updates'
    $helper = Join-Path $updates 'helper\motty-update.exe'
    $staged = Join-Path $updates '0.4.69\motty-0.4.69-windows-amd64-setup.exe'
    $hkcu = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::CurrentUser,[Microsoft.Win32.RegistryView]::Registry64)

    $phase = 'install old release'
    $old = Join-Path $PSScriptRoot 'motty-0.4.64-windows-amd64-setup.exe'
    if (Test-Path -LiteralPath $root) { throw 'Test account already has an installation.' }
    if ((Await-Exit (Direct $old '/S') 90000) -ne 0) { throw 'Old installer failed.' }
    $oldSHA = Installed '0.4.64'

    $phase = 'original binary control'
    # Without job arguments the official program exits 2 before touching files.
    $original = Direct $exe 'apply-update'
    $controlExit = Await-Exit $original 15000
    Record "installed-exe CreateProcess succeeded; incomplete-job exit=$controlExit"
    if ($controlExit -ne 2) { throw 'Original binary control did not reject the incomplete job as expected.' }

    $phase = "prepare $Mode comparison"
    $manifest = Join-Path $PSScriptRoot 'asInvoker.manifest'
    $candidateSHA = $oldSHA
    if (Test-Path -LiteralPath (Split-Path -Parent $helper)) { throw 'Unexpected pre-existing helper directory.' }
    if ($Mode -eq 'sidecar') {
        [IO.Directory]::CreateDirectory((Split-Path -Parent $helper)) | Out-Null
        Copy-Item -LiteralPath $manifest -Destination "$helper.manifest"
        Record "sidecar=$helper.manifest sha256=$((Get-FileHash -LiteralPath "$helper.manifest").Hash)"
    }
    if ($Mode -eq 'sdk') {
        # Only this disposable installed copy is changed. Updater.Launch will
        # copy it from the same install directory, just as in the other cases.
        $kit = Join-Path ${env:ProgramFiles(x86)} 'Windows Kits\10\bin'
        $mt = Get-ChildItem -Path "$kit\*\arm64\mt.exe","$kit\*\x64\mt.exe" -File -ErrorAction SilentlyContinue |
            Sort-Object FullName -Descending | Select-Object -First 1
        if (!$mt) { throw 'Windows SDK mt.exe unavailable.' }
        $before = (Get-AuthenticodeSignature -LiteralPath $exe).Status
        & $mt.FullName -nologo -manifest $manifest "-outputresource:$exe;#1"
        if ($LASTEXITCODE) { throw "Windows SDK could not embed manifest: $LASTEXITCODE" }
        $extracted = Join-Path $env:TEMP 'motty-extracted.manifest'
        & $mt.FullName -nologo "-inputresource:$exe;#1" "-out:$extracted"
        if ($LASTEXITCODE) { throw 'Could not read back embedded manifest.' }
        $level = ([xml](Get-Content -LiteralPath $extracted -Raw)).SelectSingleNode("//*[local-name()='requestedExecutionLevel']")
        if (!$level -or $level.level -cne 'asInvoker' -or $level.uiAccess -cne 'false') { throw 'Unexpected embedded manifest.' }
        $candidateSHA = Installed '0.4.64'
        if ($candidateSHA -eq $oldSHA) { throw 'SDK stamping did not change the application.' }
        Record "SDK=$($mt.FullName) embeddedLevel=asInvoker uiAccess=false signatureBefore=$before signatureAfter=$((Get-AuthenticodeSignature -LiteralPath $exe).Status)"
    }

    $phase = 'stage new installer'
    [IO.Directory]::CreateDirectory((Split-Path -Parent $staged)) | Out-Null
    $new = Join-Path $PSScriptRoot (Split-Path -Leaf $staged)
    Copy-Item -LiteralPath $new -Destination $staged
    if ((Get-FileHash -LiteralPath $staged).Hash -ne 'a169e76ff1de2d690793cf1d8a93589c636d8766110e51151933e52221f88809') { throw 'Staged digest mismatch.' }

    $phase = 'release updater launch'
    $launcher = Direct (Join-Path $PSScriptRoot 'probe.exe') ('"{0}" "{1}" "{2}"' -f $exe,$updates,$staged) $true
    $line = $launcher.StandardOutput.ReadLineAsync()
    if (!$line.Wait(25000)) { $launcher.Kill(); throw 'Timed out waiting for launch result.' }
    Record $line.Result
    $ready = $line.Result -ceq 'ready received by v0.4.64 Updater.Launch'
    $worker = $null
    if ($ready) {
        # The helper is waiting for our launcher PID, so it cannot exit yet.
        try {
            $workers = @(Get-Process -Name 'motty-update' -ErrorAction SilentlyContinue | Where-Object Path -ieq $helper)
            if ($workers.Count -ne 1) { throw 'Could not observe the waiting helper.' }
            $worker = $workers[0]
            $null = $worker.Handle
        } finally { $launcher.StandardInput.WriteLine('exit'); $launcher.StandardInput.Close() }
    }
    $launcherExit = Await-Exit $launcher 20000
    $rest = $launcher.StandardOutput.ReadToEnd().Trim()
    if ($rest) { Record $rest }
    if ((Get-FileHash -LiteralPath $helper).Hash -ne $candidateSHA) { throw 'Staged helper differs from the installed binary.' }
    Record "helper=$helper sha256=$candidateSHA launcherExit=$launcherExit"
    if ($Mode -eq 'candidate') {
        $expected = (Get-FileHash -LiteralPath (Join-Path $PSScriptRoot 'expected.manifest')).Hash
        $generated = (Get-FileHash -LiteralPath "$helper.manifest").Hash
        if ($generated -ne $expected) { throw 'Product did not stage the exact manifest from its own commit.' }
        $level = ([xml](Get-Content -LiteralPath "$helper.manifest" -Raw)).SelectSingleNode("//*[local-name()='requestedExecutionLevel']")
        if (!$level -or $level.level -cne 'asInvoker' -or $level.uiAccess -cne 'false') { throw 'Unexpected staged privilege declaration.' }
        Record "productSidecar=$helper.manifest expectedSHA256=$expected actualSHA256=$generated level=asInvoker uiAccess=false"
        if (!$ready -or $launcherExit -ne 0) { throw 'Product staging did not produce a ready helper.' }
    }

    if ($launcherExit -eq 74 -and !$ready) {
        if ((Installed '0.4.64') -ne $candidateSHA) { throw 'Unexpected changes to the previous installation.' }
        Record 'RESULT=REPRODUCED_HELPER_740'
        $phase = 'direct installer control after confirmed 740'
        if ((Await-Exit (Direct $staged '/S') 90000) -ne 0) { throw 'Direct new installer failed.' }
        Check-NewInstall
        Record 'DIRECT_INSTALL_CONTROL=UPDATED'
    } else {
        if (!$ready -or $launcherExit -ne 0) { throw 'Updater did not report readiness.' }
        $phase = 'apply verified update'
        $workerExit = Await-Exit $worker 95000
        Record "helperExit=$workerExit"
        if ($workerExit -ne 0) { throw 'Released helper failed after startup.' }
        Check-NewInstall
        Record 'RESULT=NOT_REPRODUCED_UPDATED'
    }
} catch {
    $err = $_.Exception
    Record "INCONCLUSIVE_STAGE=$phase detail=$($err.Message)"
    while ($err) {
        if ($err -is [ComponentModel.Win32Exception]) { Record "Win32Error=$($err.NativeErrorCode)"; break }
        $err = $err.InnerException
    }
    exit 1
}
exit 0
