#!/bin/sh
# Veridict installer for Linux. No sudo. Safe to re-run (repair).
set -u
URL="${VERIDICT_URL:-https://amanvicky.github.io/veridict-app/}"
APPS="$HOME/.local/share/applications"
ICONS="$HOME/.local/share/icons"
mkdir -p "$APPS" "$ICONS" || exit 1
# Icon: copy the bundled logo if present, else the entry still works.
DIR="$(cd "$(dirname "$0")/.." && pwd)"
[ -f "$DIR/logo.svg" ] && cp "$DIR/logo.svg" "$ICONS/veridict.svg" 2>/dev/null
BROWSER=""
for b in google-chrome google-chrome-stable chromium chromium-browser microsoft-edge brave-browser; do
  command -v "$b" >/dev/null 2>&1 && { BROWSER="$b"; break; }
done
if [ -n "$BROWSER" ]; then EXEC="$BROWSER --app=$URL"; else EXEC="xdg-open $URL"; fi
cat > "$APPS/veridict.desktop" <<DESKTOP
[Desktop Entry]
Type=Application
Name=Veridict
Comment=Candidate document check - local, nothing uploads
Exec=$EXEC
Icon=$ICONS/veridict.svg
Terminal=false
Categories=Office;Utility;
DESKTOP
chmod +x "$APPS/veridict.desktop"
command -v update-desktop-database >/dev/null 2>&1 && update-desktop-database "$APPS" 2>/dev/null
echo "Veridict installed: $APPS/veridict.desktop"
echo "Find it in your app launcher, or open $URL and use Install in the browser."
