#!/bin/bash
# Installs ScreenZen. Run:  sudo ./install.sh
set -euo pipefail
if [[ $EUID -ne 0 ]]; then exec sudo "$0" "$@"; fi

SRC="$(cd "$(dirname "$0")" && pwd)"
DIR=/usr/local/screenzen
USER_NAME="${SUDO_USER:-$(stat -f %Su /dev/console)}"
USER_ID="$(id -u "$USER_NAME")"
DAEMON=/Library/LaunchDaemons/com.screenzen.enforcer.plist
AGENT=/Library/LaunchAgents/com.screenzen.safari.plist

mkdir -p "$DIR" /usr/local/bin
# The root daemon runs code from here: it must not be writable by anyone else.
chown root:wheel "$DIR"; chmod 755 "$DIR"
for d in /usr/local /usr/local/bin; do
  if [[ "$(stat -f %u "$d")" != 0 ]] || [[ -n "$(find "$d" -maxdepth 0 -perm -o+w -o -maxdepth 0 -perm -g+w)" ]]; then
    echo "Warning: $d is writable by non-root users; prefer 'sudo $DIR/screenzen.py' over 'sudo screenzen'."
  fi
done
install -m 755 -o root -g wheel "$SRC/screenzen.py" "$DIR/screenzen.py"
install -m 644 -o root -g wheel "$SRC/blocked.html" "$DIR/blocked.html"
install -d -m 1733 -o root -g wheel "$DIR/queue"   # drop-box for no-sudo `screenzen add`
ln -sf "$DIR/screenzen.py" /usr/local/bin/screenzen

# Seed / extend the block list (adding never needs a challenge).
DOMAINS=$(grep -vE '^\s*(#|$)' "$SRC/blocklist.txt" || true)
if [[ -n "$DOMAINS" ]]; then
  # shellcheck disable=SC2086
  /usr/bin/python3 "$DIR/screenzen.py" add $DOMAINS
fi
chown root:wheel "$DIR/config.json" 2>/dev/null || true

cat > "$DAEMON" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.screenzen.enforcer</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string><string>$DIR/screenzen.py</string><string>enforce</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardErrorPath</key><string>/var/log/screenzen.log</string>
</dict></plist>
EOF

cat > "$AGENT" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.screenzen.safari</string>
  <key>ProgramArguments</key><array>
    <string>/usr/bin/python3</string><string>$DIR/screenzen.py</string><string>safari-watch</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Background</string>
</dict></plist>
EOF
chown root:wheel "$DAEMON" "$AGENT"
chmod 644 "$DAEMON" "$AGENT"

launchctl bootout system/com.screenzen.enforcer 2>/dev/null || true
launchctl bootout "gui/$USER_ID/com.screenzen.safari" 2>/dev/null || true
launchctl bootstrap system "$DAEMON"
launchctl bootstrap "gui/$USER_ID" "$AGENT"

echo
echo "ScreenZen installed. Blocked sites:"
/usr/bin/python3 "$DIR/screenzen.py" status
echo
echo "Next: open Safari and Chrome. macOS will ask to let 'python3' control each - click Allow."
echo "(If you miss it: System Settings > Privacy & Security > Automation.)"
echo "Logs: /var/log/screenzen.log and ~/Library/Logs/screenzen-safari.log"
