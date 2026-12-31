# Veridict installer for Windows. No admin rights. Safe to re-run (repair).
$ErrorActionPreference = "Continue"
$Url = if ($env:VERIDICT_URL) { $env:VERIDICT_URL } else { "https://amanvicky.github.io/veridict-app/" }
$Desktop = [Environment]::GetFolderPath("Desktop")
$StartMenu = Join-Path $env:APPDATA "Microsoft\Windows\Start Menu\Programs"
# Prefer Edge/Chrome app mode (own window, offline PWA); fall back to default browser.
$Browser = $null
foreach ($p in @(
  "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe",
  "${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
  "$env:ProgramFiles\Google\Chrome\Application\chrome.exe",
  "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe",
  "$env:LOCALAPPDATA\Google\Chrome\Application\chrome.exe")) {
  if (Test-Path $p) { $Browser = $p; break }
}
$Shell = New-Object -ComObject WScript.Shell
foreach ($Dir in @($Desktop, $StartMenu)) {
  try {
    if (-not (Test-Path $Dir)) { New-Item -ItemType Directory -Force $Dir | Out-Null }
    $Link = $Shell.CreateShortcut((Join-Path $Dir "Veridict.lnk"))
    if ($Browser) { $Link.TargetPath = $Browser; $Link.Arguments = "--app=$Url" }
    else { $Link.TargetPath = $Url }
    $Link.Description = "Veridict - candidate document check (local, nothing uploads)"
    $Link.Save()
    Write-Host "Shortcut created: $Dir\Veridict.lnk"
  } catch { Write-Host "Could not create shortcut in $Dir - open $Url and use Install in the browser." }
}
Write-Host "Veridict installed. Opening it now - first load saves the offline copy."
try { if ($Browser) { Start-Process $Browser "--app=$Url" } else { Start-Process $Url } } catch { Start-Process $Url }
