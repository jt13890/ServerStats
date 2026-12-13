#!/data/data/com.termux/files/usr/bin/sh
# Installs the ServerStats agent on an Android phone, inside Termux.
#
# Run it in Termux, as your normal Termux user (not root, and not with sudo):
#   curl -fsSL https://stats.example.com/api/agent/install-termux.sh \
#     | sh -s -- --url https://stats.example.com --join <JOIN KEY> [--name j3]
# ...or with a token you put in config.yaml yourself: --token <TOKEN>
#
# What it needs on the phone, and will tell you about rather than install:
#   * Termux and the Termux:API app, from the same source (both from F-Droid,
#     or both from Google Play). Mixing sources means different signatures and
#     the two apps can't talk to each other.
#   * the termux-api, python and termux-services packages:
#       pkg install termux-api python termux-services
#
# Options:
#   --name NAME        with --join: the name to show (default: this phone's hostname)
#   --interval N       seconds between reports (default 15)
#   --gps-interval N   seconds between GPS fix attempts (default 5, its own loop)
#   --buffer-hours N   hours of reports to keep while the server is away (default 48, max 48)
#   --ca-file PATH     CA bundle for a server with a private certificate
#   --no-gps           don't collect GPS at all (battery, signal and host stats only)
#   --uninstall        stop and remove the service, the agent and its settings
#
# Remote updates are off on Android, as on Windows: to update, run this again.
set -eu

URL=""
TOKEN=""
JOIN=""
NAME=""
INTERVAL="15"
GPS_INTERVAL="5"
BUFFER_HOURS="48"
CA_FILE=""
NO_GPS=0
UNINSTALL=0

PREFIX="${PREFIX:-/data/data/com.termux/files/usr}"
BIN="$PREFIX/bin/serverstats-agent"
ENV_FILE="$PREFIX/etc/serverstats-agent.env"
SVDIR="$PREFIX/var/service/serverstats-agent"
LOGDIR="$PREFIX/var/log/sv/serverstats-agent"
STATE_DIR="$PREFIX/var/lib/serverstats-agent"
SERVICE=serverstats-agent

die() { echo "error: $*" >&2; exit 1; }
usage() { die "usage: install-termux.sh --url <server url> (--join <join key> [--name name] | --token <token>) [--interval 15] [--gps-interval 5] [--buffer-hours 48] [--no-gps] [--ca-file path] | --uninstall"; }

while [ $# -gt 0 ]; do
    case "$1" in
        --url) URL="${2:-}"; shift 2 ;;
        --token) TOKEN="${2:-}"; shift 2 ;;
        --join) JOIN="${2:-}"; shift 2 ;;
        --name) NAME="${2:-}"; shift 2 ;;
        --interval) INTERVAL="${2:-}"; shift 2 ;;
        --gps-interval) GPS_INTERVAL="${2:-}"; shift 2 ;;
        --buffer-hours) BUFFER_HOURS="${2:-}"; shift 2 ;;
        --ca-file) CA_FILE="${2:-}"; shift 2 ;;
        --no-gps) NO_GPS=1; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        *) usage ;;
    esac
done

[ "$(id -u)" -ne 0 ] || die "run this as your normal Termux user, not as root"
[ -d "$PREFIX/bin" ] || die "this doesn't look like Termux ($PREFIX/bin is missing). Run it inside the Termux app."

if [ "$UNINSTALL" -eq 1 ]; then
    if [ -d "$SVDIR" ]; then
        sv force-stop "$SERVICE" >/dev/null 2>&1 || true
        touch "$SVDIR/down" 2>/dev/null || true
        rm -rf "$SVDIR"
    fi
    rm -f "$BIN" "$ENV_FILE"
    rm -rf "$STATE_DIR"
    echo "ServerStats agent removed. Its logs are still in $LOGDIR; delete them if you want them gone."
    echo "Nothing else on the phone was changed: Termux, Termux:API and any adb settings are untouched."
    exit 0
fi

MODES=0
for v in "$TOKEN" "$JOIN"; do [ -n "$v" ] && MODES=$((MODES + 1)); done
[ "$MODES" -eq 1 ] || { [ "$MODES" -eq 0 ] && usage; die "use one of --join or --token"; }
[ -n "$URL" ] || die "--url is required"
URL="${URL%/}"

# -- what's missing? Say exactly what, and don't install apps behind your back --
MISSING=""
note_missing() { MISSING="$MISSING
  * $1"; }

command -v python3 >/dev/null 2>&1 || note_missing "python3 is not installed:   pkg install python"
command -v sv >/dev/null 2>&1 || note_missing "termux-services is not installed:   pkg install termux-services
    (after installing it, close Termux completely and reopen it, so its startup
     script runs and runsv starts)"
HAVE_API_PKG=1
command -v termux-battery-status >/dev/null 2>&1 || HAVE_API_PKG=0
[ "$HAVE_API_PKG" -eq 1 ] || note_missing "the termux-api package is not installed:   pkg install termux-api"
if [ "$NO_GPS" -eq 0 ] && [ "$HAVE_API_PKG" -eq 1 ] && ! command -v termux-location >/dev/null 2>&1; then
    note_missing "termux-location is missing from the termux-api package:   pkg install termux-api"
fi

# The termux-api package is only the command-line half. The other half is the
# Termux:API *app*, and the only honest way to know it's there and talking is
# to ask it something and see whether it answers.
if [ "$HAVE_API_PKG" -eq 1 ]; then
    if ! BATTERY=$(timeout 15 termux-battery-status 2>/dev/null) || [ -z "$BATTERY" ] \
            || [ "${BATTERY#*API_ERROR}" != "$BATTERY" ]; then
        note_missing "the Termux:API app isn't answering (termux-battery-status returned nothing).
    Install the Termux:API app from the same source as Termux itself - both
    from F-Droid, or both from Google Play. Apps from different sources are
    signed differently and can't talk to each other. Then open it once."
    fi
fi

if [ -n "$MISSING" ]; then
    echo "Can't install yet. What's missing:$MISSING" >&2
    echo "" >&2
    die "install the above, then run this again"
fi

# -- install the agent ---------------------------------------------------------
SRC_DIR=$(dirname "$0" 2>/dev/null || echo .)
if [ -f "$SRC_DIR/serverstats_agent.py" ]; then
    install -m 0700 "$SRC_DIR/serverstats_agent.py" "$BIN"
else
    TMP=$(mktemp)
    trap 'rm -f "$TMP"' EXIT
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --max-redirs 0 ${CA_FILE:+--cacert "$CA_FILE"} "$URL/api/agent/serverstats_agent.py" -o "$TMP"
    elif command -v wget >/dev/null 2>&1; then
        wget -q --max-redirect=0 ${CA_FILE:+--ca-certificate="$CA_FILE"} -O "$TMP" "$URL/api/agent/serverstats_agent.py"
    else
        die "need curl or wget to download the agent:   pkg install curl"
    fi
    head -n 1 "$TMP" | grep -q python3 || die "that download wasn't the agent (is /api/agent/ excluded from your SSO proxy?)"
    install -m 0700 "$TMP" "$BIN"
fi

# -- join, or keep the token this phone already has ----------------------------
if [ -n "$JOIN" ]; then
    if [ -f "$ENV_FILE" ] && [ "$(sed -n 's/^SERVERSTATS_URL=//p' "$ENV_FILE")" = "$URL" ]; then
        TOKEN=$(sed -n 's/^SERVERSTATS_TOKEN=//p' "$ENV_FILE")
    fi
    if [ -z "$TOKEN" ]; then
        [ -n "$NAME" ] || NAME=$(hostname 2>/dev/null || echo android)
        NAME=$(printf '%s' "$NAME" | tr -c 'A-Za-z0-9._-' '-' | cut -c1-64)
        # The join key goes in through the environment, never argv, so it can't
        # be read out of `ps` by anything else on the phone.
        OUT=$(SERVERSTATS_JOIN_KEY="$JOIN" python3 "$BIN" --enroll "$NAME" --url "$URL" ${CA_FILE:+--ca-file "$CA_FILE"}) || exit 1
        TOKEN=${OUT#* }
        echo "Joined ServerStats as ${OUT%% *}."
    fi
fi
[ -n "$TOKEN" ] || die "no token: pass --join <join key> or --token <token>"

# -- settings, readable only by this user --------------------------------------
# The token lives here and is passed with --env-file, never on the command line,
# where any other app able to read /proc could see it in `ps`.
mkdir -p "$PREFIX/etc" "$STATE_DIR"
umask 077
cat > "$ENV_FILE" <<EOF
SERVERSTATS_URL=$URL
SERVERSTATS_TOKEN=$TOKEN
SERVERSTATS_INTERVAL=$INTERVAL
SERVERSTATS_GPS_INTERVAL=$GPS_INTERVAL
SERVERSTATS_BUFFER_HOURS=$BUFFER_HOURS
SERVERSTATS_STATE_DIR=$STATE_DIR
SERVERSTATS_ANDROID=1
SERVERSTATS_UPDATES=0
SERVERSTATS_GPS=$([ "$NO_GPS" -eq 1 ] && echo 0 || echo 1)
EOF
[ -n "$CA_FILE" ] && echo "SERVERSTATS_CA_FILE=$CA_FILE" >> "$ENV_FILE"
chmod 600 "$ENV_FILE"
umask 022

# -- the runit service ---------------------------------------------------------
# termux-wake-lock keeps the CPU awake so the agent keeps measuring while the
# screen is off. Without it Android suspends the process between fixes and the
# track turns into a handful of points an hour.
mkdir -p "$SVDIR/log"
cat > "$SVDIR/run" <<EOF
#!$PREFIX/bin/sh
exec 2>&1
termux-wake-lock 2>/dev/null || true
exec $BIN --env-file $ENV_FILE
EOF
chmod 0700 "$SVDIR/run"

# svlogd rotates the log itself, so it can't fill the phone.
mkdir -p "$LOGDIR"
cat > "$SVDIR/log/run" <<EOF
#!$PREFIX/bin/sh
exec svlogd -tt $LOGDIR
EOF
chmod 0700 "$SVDIR/log/run"
rm -f "$SVDIR/down"   # start with the phone, not only when asked

if command -v sv-enable >/dev/null 2>&1; then
    sv-enable "$SERVICE" >/dev/null 2>&1 || true
fi
sv restart "$SERVICE" >/dev/null 2>&1 || sv up "$SERVICE" >/dev/null 2>&1 || \
    echo "note: couldn't talk to runit yet. Close Termux completely, reopen it, then run: sv up $SERVICE" >&2

cat <<EOF

ServerStats agent $(python3 "$BIN" --version) installed and started.
  settings   $ENV_FILE  (token inside, readable only by you)
  logs       sv status $SERVICE   ·   tail -f $LOGDIR/current
  stop/start sv down $SERVICE   ·   sv up $SERVICE

Three things Android needs you to allow. None of them can be set from inside
Termux, so run them once from a computer with the phone plugged in and USB
debugging on. Nothing below is run for you.

1. Let Termux:API take GPS fixes more often than once every 10 minutes.
   Android 8 and newer throttle background apps to one fix per 10 minutes
   unless the app is on this list. Read it first and add to it, because
   writing the setting replaces whatever was there:

     adb shell settings get global location_background_throttle_package_whitelist
     adb shell settings put global location_background_throttle_package_whitelist com.termux.api

   (if the first command printed a list, put com.termux.api on the end of it,
   comma-separated, instead of on its own)

2. Give Termux:API permission to use the location, if you haven't tapped
   "Allow" on the phone already:

     adb shell pm grant com.termux.api android.permission.ACCESS_FINE_LOCATION

   On Android 10 and newer, also:

     adb shell pm grant com.termux.api android.permission.ACCESS_BACKGROUND_LOCATION

3. Keep Doze from stopping the agent while the phone sits still:

     adb shell dumpsys deviceidle whitelist +com.termux
     adb shell dumpsys deviceidle whitelist +com.termux.api

   On the phone itself this is Settings > Apps > Termux > Battery >
   "not optimised" (the wording moves around between versions).

Then check the dashboard: the phone should appear within seconds, and its page
should show a GPS track filling in every few seconds. If fixes arrive about 10
minutes apart, step 1 didn't take - the agent says so in its log too.

To start the agent when the phone boots, install the Termux:Boot app (same
source as Termux) and open it once, then:

  mkdir -p ~/.termux/boot
  printf '#!%s/bin/sh\\ntermux-wake-lock\\nsv up %s\\n' "$PREFIX" "$SERVICE" > ~/.termux/boot/serverstats
  chmod +x ~/.termux/boot/serverstats

Updating: run this installer again (it keeps the token). The server can't push
code to a phone - remote updates are off on Android.
EOF
