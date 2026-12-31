# Install Veridict (Windows, Mac, Linux)

Veridict is a web app: nothing to compile, no admin rights, no account.
It installs like an app and works offline after the first load. Low-end
PCs are fine — lighter reading passes switch on automatically.

## Easiest: install from the browser
Open the Veridict page, then **Install & health → Install Veridict**
(or browser menu → Install app / Add to Dock / Add to Home screen).

## Or run the installer for your system
- **Windows:** double-click `windows/Install-Veridict.bat`
  (creates Desktop + Start Menu shortcuts, opens like an app in Edge/Chrome).
  Remove with `windows/Uninstall-Veridict.bat`.
- **Mac:** double-click `mac/install-mac.command`
  (creates `~/Applications/Veridict.app`). Remove with `mac/uninstall-mac.command`.
- **Linux:** run `linux/install-linux.sh`
  (creates a desktop entry + icon). Remove with `linux/uninstall-linux.sh`.

Installers are idempotent: run them again any time to repair a broken
shortcut. They never need sudo/admin and never touch candidate documents.

## Offline / local copy
Serve this folder on your own machine (no internet needed after download):
`python3 -m http.server 8765` then open `http://127.0.0.1:8765/`.
If the port is busy, pick another, e.g. `8766`. Settings and licence stay
in that browser; documents are read on the device and never stored.

## If anything looks stuck
Open **Install & health → Repair** in the app. It clears the cached copy
and reloads a fresh matched version, keeping settings and licence.
Corrupt saved values are quarantined automatically, full browser storage
is pruned and retried, and an update never reloads away a loaded pack.
