#!/bin/sh
# Veridict installer for Mac. No admin rights. Safe to re-run (repair).
set -u
URL="${VERIDICT_URL:-https://amanvicky.github.io/veridict-app/}"
APP="$HOME/Applications/Veridict.app"
mkdir -p "$APP/Contents/MacOS" "$HOME/Applications" || exit 1
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleName</key><string>Veridict</string>
<key>CFBundleExecutable</key><string>Veridict</string>
<key>CFBundleIdentifier</key><string>labs.elugam.veridict</string>
<key>CFBundleVersion</key><string>3.2.0</string>
<key>CFBundlePackageType</key><string>APPL</string>
</dict></plist>
PLIST
cat > "$APP/Contents/MacOS/Veridict" <<LAUNCH
#!/bin/sh
URL="$URL"
if [ -d "/Applications/Google Chrome.app" ]; then
  open -na "Google Chrome" --args --app="\$URL" || open "\$URL"
elif [ -d "/Applications/Microsoft Edge.app" ]; then
  open -na "Microsoft Edge" --args --app="\$URL" || open "\$URL"
else
  open "\$URL"
fi
LAUNCH
chmod +x "$APP/Contents/MacOS/Veridict"
echo "Veridict installed: $APP"
echo "Opening it now - first load saves the offline copy. Drag it to the Dock if you like."
open "$APP" || open "$URL"
