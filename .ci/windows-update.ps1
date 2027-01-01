# Exercise the real installer and the same Rust installation path as the client.
param(
    [string]$Target = 'x86_64-pc-windows-msvc',
    [string]$Setup,
    [string]$Source,
    [string]$TestBinary,
    [switch]$InstallerOnly,
    [switch]$SkipMachine
)
$ErrorActionPreference = 'Stop'
if (!$Source) {
    $build = (cargo metadata --locked --no-deps --format-version 1 | ConvertFrom-Json).target_directory
    $Source = Join-Path $build "$Target/release"
}
if (!$Setup) {
    $packages = @(Get-ChildItem release-assets/*-windows-x64-setup.exe)
    if ($packages.Count -ne 1) { throw 'Missing or ambiguous installer' }
    $Setup = $packages[0].FullName
}
$env:INKSON_SMOKE_SETUP = (Resolve-Path -LiteralPath $Setup).Path
$env:INKSON_SMOKE_DIGEST = (Get-FileHash -LiteralPath $Setup).Hash.ToLowerInvariant()
if ((Get-Content -LiteralPath "$Setup.sha256" -Raw).Trim() -cne "$env:INKSON_SMOKE_DIGEST  $(Split-Path -Leaf $Setup)") {
    throw 'Installer digest mismatch'
}

function Invoke-InksonSetup([string]$File, [string[]]$Options) {
    $process = Start-Process -FilePath $File -ArgumentList $Options -WindowStyle Hidden -Wait -PassThru
    if ($process.ExitCode -ne 0) { throw "Setup failed with exit code $($process.ExitCode)" }
}

function Assert-InksonFiles([string]$Dir) {
    foreach ($file in @('inkson.exe', 'assets/notification.wav')) {
        if ((Get-FileHash -LiteralPath "$Dir/$file").Hash -ne (Get-FileHash -LiteralPath "$Source/$file").Hash) {
            throw "Installed file differs from release build ($file)"
        }
    }
}

$key = 'Software\Microsoft\Windows\CurrentVersion\Uninstall\org.arkret.inkson_is1'
$user = "HKCU:\$key"
$machine = "HKLM:\$key"
if ((Test-Path $user) -or (Test-Path $machine)) { throw 'Use a clean Windows test host' }
$base = if ($env:RUNNER_TEMP) { $env:RUNNER_TEMP } else { (Resolve-Path 'artifacts/windows-update/run').Path }
$scopes = @('Portable','User')
if (!$SkipMachine) { $scopes += 'Machine' }
foreach ($scope in $scopes) {
    $root = if ($scope -eq 'Machine') { $env:ProgramFiles } else { $base }
    $dir = Join-Path $root "Inkson update $scope $([guid]::NewGuid())"
    $env:INKSON_SMOKE_DIR = $dir
    $env:INKSON_SMOKE_SCOPE = $scope
    $options = @('/VERYSILENT','/SP-','/SUPPRESSMSGBOXES','/NORESTART')
    if ($scope -eq 'Portable') {
        New-Item -ItemType Directory -Path "$dir/assets" | Out-Null
    } else {
        $flag = if ($scope -eq 'Machine') { '/ALLUSERS' } else { '/CURRENTUSER' }
        Invoke-InksonSetup $Setup ($options + @($flag, ('/DIR="{0}"' -f $dir)))
        Assert-InksonFiles $dir
    }
    try {
        # Ensure an installer that silently writes to another location cannot pass.
        Set-Content -LiteralPath "$dir/inkson.exe" -Value 'old executable'
        Set-Content -LiteralPath "$dir/assets/notification.wav" -Value 'old asset'
        if ($scope -eq 'Portable') {
            $wrong = "$dir wrong"
            $bad = $options + @('/CURRENTUSER','/INKSONPORTABLE=1',('/DIR="{0}"' -f $wrong),('/INKSONUPDATE="{0}"' -f $dir))
            $attempt = Start-Process -FilePath $Setup -ArgumentList $bad -WindowStyle Hidden -Wait -PassThru
            if ($attempt.ExitCode -ne 7 -or (Test-Path "$wrong/inkson.exe")) { throw 'Destination mismatch accepted' }
        }
        $test = 'updates::windows::tests::packaged_upgrade'
        if ($InstallerOnly) {
            # Fast packaging check without building the full desktop client.
            $flag = if ($scope -eq 'Machine') { '/ALLUSERS' } else { '/CURRENTUSER' }
            $upgrade = $options + @($flag, '/NORESTARTAPPLICATIONS', '/NOCLOSEAPPLICATIONS',
                ('"/DIR={0}"' -f $dir), ('"/INKSONUPDATE={0}"' -f $dir))
            if ($scope -eq 'Portable') { $upgrade += '/INKSONPORTABLE=1' }
            Invoke-InksonSetup $Setup $upgrade
        } elseif ($TestBinary) {
            $output = & $TestBinary $test --ignored --exact
        } else {
            $output = cargo host-test --features desktop -- $test --ignored --exact
        }
        if (!$InstallerOnly) {
            $output | Write-Host
            if ($LASTEXITCODE -ne 0 -or !($output -match '1 passed')) { throw "$scope upgrade failed" }
        }
        Assert-InksonFiles $dir
        if ((Test-Path $machine) -ne ($scope -eq 'Machine') -or (Test-Path $user) -ne ($scope -eq 'User')) {
            throw "$scope update changed installation scope"
        }
        if ($scope -eq 'Portable' -and (Test-Path "$dir/unins000.exe")) { throw 'Portable registration' }
        if ($scope -ne 'Portable') {
            $hive = if ($scope -eq 'Machine') { $machine } else { $user }
            $location = (Get-ItemProperty -LiteralPath $hive).InstallLocation
            if ($location.TrimEnd('\') -ne $dir) { throw "Wrong uninstall location $location" }
        }
        Write-Host "Verified $scope update in $dir"
    } finally {
        if ($scope -ne 'Portable' -and (Test-Path "$dir/unins000.exe")) {
            Invoke-InksonSetup "$dir/unins000.exe" $options
            if ((Test-Path "$dir/inkson.exe") -or (Test-Path $user) -or (Test-Path $machine)) {
                throw "$scope removal failed"
            }
        }
    }
}
