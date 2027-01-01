$ErrorActionPreference = 'Stop'
$bootstrap = Join-Path $env:RUNNER_TEMP 'innosetup-6.7.4.exe'
$url = 'https://github.com/jrsoftware/issrc/releases/download/is-6_7_4/innosetup-6.7.4.exe'
Invoke-WebRequest -Uri $url -OutFile $bootstrap
$expected = 'a549929319f9120716677c685535ca4671e4b937b5fdc87e2585f32d8eb30e8c'
if ((Get-FileHash -LiteralPath $bootstrap -Algorithm SHA256).Hash -ne $expected) {
  throw 'Inno Setup download did not match its pinned SHA-256.'
}
$compiler = Join-Path $env:RUNNER_TEMP 'inno-6.7.4'
$arguments = @('/PORTABLE=1', '/CURRENTUSER', '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART', ('/DIR="{0}"' -f $compiler))
$process = Start-Process -FilePath $bootstrap -ArgumentList $arguments -WindowStyle Hidden -Wait -PassThru
if ($process.ExitCode -ne 0 -or -not (Test-Path -LiteralPath (Join-Path $compiler 'ISCC.exe'))) {
  throw "Inno Setup compiler installation failed ($($process.ExitCode))."
}
$compiler >> $env:GITHUB_PATH
