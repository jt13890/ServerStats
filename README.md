# ServerStats

A small, self-hosted dashboard for the Linux and Windows machines you run, and for Android phones through [Termux](#android--termux-hosts). It tracks:

- **CPU**: total utilization, per-core count, load average (Linux; Windows has no load average)
- **RAM**: used/available memory and swap
- **Disk utilization**: per-device busy %, read/write throughput
- **Storage space**: used/free per filesystem, tracked over time so you can see disks filling up
- **Network** throughput, **load average**, **task counts** and **processes** (sortable/filterable, like `top` for your whole fleet)
- **Docker** (optional, Linux): CPU, memory, disk I/O, network and disk space per compose stack and container
- **Temperatures**: CPU, drive, GPU and board sensors, with a history chart of the hottest CPU sensor. Linux reads them from `hwmon`; Windows, without administrator rights, gets the ACPI thermal zones and NVIDIA GPU temperature. See [Temperatures](#temperatures)
- **GPU** (optional, Windows): how busy each GPU is and how much of its memory is in use, for NVIDIA, AMD and Intel. Turn it on from the host's page or install with `-Gpu`. See [Windows hosts](#windows-hosts)
- **Overall load**: two bars per host on the overview, out of 100%. **Load** is the 3-day average. **1% high** is the busiest 1% of the past 7 days (about 1¾ hours), averaged, so it shows what the load looks like when the server is at its peak. Load combines CPU, memory and disk I/O using the "volume" metric from Sandpiper ([Wood et al., NSDI 2007](https://www.usenix.org/legacy/events/nsdi07/tech/full_papers/wood/wood_html/index.html)), expressed as a percentage: 100% × (1 − (1−CPU)(1−memory)(1−disk)). It rises the busier any resource is, and faster when several are busy at once. It reads 100% (**Full**) when one of them is maxed out, and 90% and up is marked **Warning**. Storage has its own meter and doesn't count toward load. The bars are split into colored segments, one per resource, sized by each one's factor in the volume, −ln(1−u). That factor grows sharply as a resource nears full, but a quieter resource still shows, so you can see what's driving the load. Hover them for the breakdown.
- **Load peaks**: each host's page charts the past week's load every 5 minutes, colored by resource, and lists the busiest times. Pick one, or click anywhere on the chart, to see what was running then: the top processes by CPU and by memory, Docker stacks, and the busiest disks. ServerStats keeps the busiest moment of every 5 minutes for 30 days (about 4 MB per host), then the busiest of every hour.
- **Any point in time**: click any point on a host's history charts (or use the arrow keys and Enter) to see what was happening then. You get that moment's CPU, memory, swap, disk, network, load average, tasks, storage and temperature, its load breakdown, and the top processes, Docker stacks and disks at the busiest recorded moment around it. While a past moment is open, the live parts of the page (tiles, Docker, processes, charts) are paused so nothing shifts under you. **Back to live** resumes them.
- **Zoom**: drag across any history chart to zoom all of them into that span, as many times as you like. **Reset zoom**, or any range button, zooms back out. Older history shows at the finest detail still kept: raw samples for 3 days, then 5-minute and then hourly averages.
- **Android phones** (optional): a phone running the agent in Termux reports what Android lets it read, plus its **GPS track** on a map with a time range and GPX/CSV downloads, **battery** (charge, charging state, temperature) and **cellular signal**, each with its own history chart. See [Android / Termux hosts](#android--termux-hosts)
- **Graph or pie**: every chart card on a host's page has a **Graph | Pie** switch (remembered in your browser). A pie shows the same data over the same range, as the average (storage: the latest sample). Statistics that are parts of a total, like disk read vs write, network received vs sent, and processes vs threads, are a pie of each one's share. Statistics that are a percent of something, like CPU, memory, swap, each disk's space, load per core and temperature, are one ring per series, filled to that percent. Hover a slice or ring for its value.
- **Abnormalities**: each host's page has a card listing what's wrong or odd: journal errors that keep repeating, failed systemd units, network links that dropped, and a low battery. A host with something unmuted and current gets a ⚠ badge on the overview. See [Abnormalities](#abnormalities)
- **Fleet load graph**: the overview has one graph of every server's overall load (6 hours to 30 days) above the host tiles. Click a server's chip to show or hide it; **Show these by default** saves the selection on the server, and servers added later start shown

History is kept forever, and the charts go from the last hour out to a full year. Full-detail samples are kept for 3 days, 5-minute averages for 90 days, and hourly averages after that, so each year of history is only a few MB per host. To free up space, click **Prune** in the top bar. It deletes history older than 1 month, 3 months, 6 months, 1 year, 2 years or 3 years, for all hosts or just one, and shows how much will go before you confirm.

**GPS fixes, battery and cellular readings are never rolled up.** They live in their own tables and are kept exactly as reported, however old: averaging a track would destroy it. They are also the one thing a roll-up or compaction never touches. **Prune** is the only thing that can delete them, and it won't unless you tick **Also delete GPS tracks, battery and signal readings**, which is off every time you open the dialog; the preview counts and sizes them separately. A phone sampling GPS every 5 seconds stores roughly 2 MB of fixes a day. It runs in one Docker container with SQLite, has no build step, and is designed to sit behind **Authentik**.

## How hosts are monitored: agent or SSH

Both modes run the same collector (`agent/serverstats_agent.py`). It uses only the Python standard library, needs Python 3.6+, and reads everything from `/proc` (or, on Windows, from the Win32 APIs through `ctypes`). You can mix both modes in one fleet. Windows hosts use the push agent only; see [Windows hosts](#windows-hosts).

| | **Push agent** (recommended) | **SSH pull** |
|---|---|---|
| Install on host | One Python file plus a systemd or OpenRC service on Linux, or a per-user startup entry (or a boot-time scheduled task) on Windows, with a one-line installer | One Python file plus a locked-down `authorized_keys` entry (a one-line installer) |
| Network | Host makes outbound HTTPS to ServerStats. Works behind NAT, and the host needs no open ports | ServerStats must reach the host's SSH port |
| If the ServerStats server is compromised | The attacker can push agent code to Linux hosts that accept [remote updates](#updating-agents) (the default), running as the agent's user. Windows agents never accept remote updates. Install with `--no-updates` and the server can no longer send code, but it can still ask the agent to list file names and sizes ([disk usage scans](#disk-usage-scans)) | The attacker can make hosts run the collector, and nothing else: the key is locked to it by a forced command |
| Runs as | Dedicated unprivileged `serverstats-agent` user (in a locked-down sandbox under systemd), plus a separate read-only [scan helper](#disk-usage-scans) that does disk usage scans as root. On Windows: your own account, with no administrator rights, or `LOCAL SERVICE` | Unprivileged `serverstats` user |
| Accuracy | CPU and disk rates are averaged over the whole report interval | 1-second sample at each poll |

**Why agents are the default:** a monitoring server that holds SSH keys to every machine is a juicy target, and this one is internet-facing. With the push model, the server never has credentials for your hosts. Each host only has a token that lets it submit its own stats. The one thing a host trusts the server with is remote updates, and you can turn those off per host. SSH mode is handy when a host can't reach the server, or you'd rather not run a service on it.

## Quick start

```sh
git clone <this repo> serverstats && cd serverstats
docker compose up -d --build
```

That's all. On first start, ServerStats writes a complete, commented `config/config.yaml` (it's bind-mounted into the container) and generates the join key that hosts use to add themselves. Edit the config when you want to change settings or add SSH hosts, then run `docker compose restart`. History, the join key and the SSH key live in the `serverstats-data` Docker volume.

The app listens on `127.0.0.1:8080`, so it's not reachable from other machines until you put a reverse proxy in front (see [Putting it behind Authentik](#putting-it-behind-authentik)). By default it **rejects UI and API requests that don't carry Authentik's `X-authentik-username` header** (`require_auth_header: true`).

**Trying it on your LAN before Authentik is set up:** create a `.env` file next to `docker-compose.yml` with:
```sh
SERVERSTATS_BIND=0.0.0.0
SERVERSTATS_REQUIRE_AUTH_HEADER=false
# SERVERSTATS_PORT=8081   # if 8080 is taken
```
Then run `docker compose up -d`. Anyone on your network can view the dashboard, so remove these two lines once Authentik is in front.

## Adding hosts

The easiest way is the **Add host** button in the UI. It generates a token and gives you ready-to-paste config and commands. Here is what it does, for reference:

### Agent

On a Linux host (needs systemd or OpenRC, `python3`, and `curl` or `wget`), run the command from **Add host** in the UI. It looks like this (for Windows, see [Windows hosts](#windows-hosts)):
```sh
curl -fsSL https://stats.example.com/api/agent/install.sh \
  | sudo sh -s -- --url https://stats.example.com --join <join key> [--name nas]
```
The host joins with the server's **join key** and appears on the dashboard within seconds. No config edit or restart is needed.
- **Tokens:** the server gives the host its own token, and stores only a hash of it.
- **Naming:** the host uses its hostname unless you pass `--name`. Names must be unique, so a host can't take over another's name.
- **Reinstalling** keeps the token the host already has.
- **The join key** is only good for adding hosts, but anyone with it can add one, so treat it like a password. **Add host → Make a new join key** replaces it; hosts that already joined keep working.
- **Renaming:** enrolled hosts have a **Rename** button on their page. History, settings and the token stay with the host. The agent's `--name` only matters for the first join, so reinstalling with the old name later would add a new host.
- **Removing:** enrolled hosts have a **Remove host** button, which deletes them and their history.
- **Turning joining off:** set `enrollment: false` in the config.

Alternatively, list the host in `config/config.yaml` yourself (`name`, `mode: agent`, and a token from `openssl rand -hex 32`), restart ServerStats, and install with `--token <the token>` instead of `--join`.

   This installs `/usr/local/bin/serverstats-agent`, writes the token to `/etc/serverstats-agent.env`, and starts the service:
   - **systemd:** a hardened `serverstats-agent.service` running as the unprivileged `serverstats-agent` system user. Logs: `journalctl -u serverstats-agent -f`.
   - **OpenRC** (Alpine, postmarketOS, Gentoo): an `/etc/init.d/serverstats-agent` service supervised by `supervise-daemon`, running as a dedicated unprivileged `serverstats-agent` user. The agent reads the token from the env file (readable only by root and that user), so it never appears in `ps`. Logs: `/var/log/serverstats-agent.log`.

   To remove it, run the same script with `--uninstall`.

   Add `--docker` for the Docker section (see below), and `--no-updates` to refuse [remote updates](#updating-agents). Other installer options: `--interval 15` sets seconds between reports, and `--ca-file /path/ca.pem` is for a private CA. Longer intervals are fine: the agent tells the server its interval, so a host is only marked offline after it misses about three reports.

   You can also run the installer from a checkout of this repo (`sudo ./agent/install.sh --url … --token …`). With neither systemd nor OpenRC (e.g. inside a container), run the agent under your init system of choice: `/usr/local/bin/serverstats-agent --env-file /etc/serverstats-agent.env`.

The agent identifies itself only by its token. A host can't report as another host.

### Windows hosts

The same agent runs on Windows 10 / Server 2016 and newer, **without administrator rights**. All it needs is Python 3.6+ (`winget install Python.Python.3.12` works for just your account). In a normal PowerShell, run the command from **Add host**:
```powershell
& ([scriptblock]::Create((irm 'https://stats.example.com/api/agent/install.ps1'))) `
  -Url 'https://stats.example.com' -Join '<join key>' [-Name 'desktop-1'] [-Gpu]
```
The installer puts the agent and its settings in `%LOCALAPPDATA%\ServerStats` (only you and administrators can read them) and starts it hidden in the background whenever you sign in; it's your own `Run` registry entry, nothing system-wide. Logs: `%LOCALAPPDATA%\ServerStats\logs\agent.log` (rotated at 1 MB). Other options: `-Token` instead of `-Join`, `-Interval 15`, `-CaFile`, `-Python path\to\python.exe`, and `-Uninstall`.

For a machine that should report from boot, before anyone signs in (a Windows server), run the installer from an elevated PowerShell with **`-Service`** instead. That installs a scheduled task that starts at boot, restarts if the agent stops, and runs as the unprivileged `LOCAL SERVICE` account (the agent then lives in `C:\ProgramData\ServerStats`). It needs Python installed for all users, or `-RunAsSystem`. Use one mode or the other on a host.

**GPU.** Turn on GPU stats with `-Gpu`, or with the **Turn on GPU stats** button on the host's page (the same kind of switch as Docker's). You get a card with each GPU's busy percentage (the busiest engine, like Task Manager, and which engine it is: 3D, VideoEncode...) and its memory. It works for NVIDIA, AMD and Intel from the Windows performance counters, which any user can read; it needs Windows 10 1709 or newer and a WDDM 2.0 driver. GPU stats are live only (no history graphs yet), and temperature and power aren't included because Windows doesn't offer them without vendor tools.

What differs from Linux:
- **Push agent only.** There is no SSH pull mode, and no Docker section: the Windows agent never touches Docker.
- **Disk usage scans work here too** (untested on real Windows hosts so far: it skips junctions and mount points rather than following them).
- **No load average.** Windows doesn't have one, so the host page leaves it out. The overall Load meters still work: they come from CPU, memory and disk I/O.
- **Updates:** remote updates are off. To update, rerun the installer (it keeps the host's token).
- **Processes** are read the way Task Manager reads them, so a standard user sees CPU and memory for every process. The owner account and the executable's full path (instead of the command line) are only known for processes your account may open, so other users' and protected processes show their name only.
- **Disks** are the fixed drives (C:, D:, …); network, optical and removable drives are left out. Disk I/O is read from each physical drive, and network totals from the physical adapters.

### Android / Termux hosts

An Android phone can report like any other host, with no root. It runs the same agent inside
[Termux](https://f-droid.org/packages/com.termux/), reports what Android lets it read, and adds what
only a phone has: where it is, how full its battery is and what its signal is doing. It was built for
a Galaxy J3 on Android 8.1 used as a cellular relay, where the **GPS track is the point**: it is the
backup tracker if the thing carrying the phone goes missing.

**On the phone, first.** Install **Termux** and **Termux:API** from the same source (both from F-Droid,
or both from Google Play - apps from different sources can't talk to each other), open Termux:API once,
then in Termux:

```sh
pkg install termux-api python termux-services
```

Close Termux completely and reopen it (that starts `runsv`), then run the command from **Add host →
Android**, which looks like:

```sh
curl -fsSL https://stats.example.com/api/agent/install-termux.sh | sh -s -- --url 'https://stats.example.com' --join '<join key>'
```

The installer checks what's missing and says so rather than installing anything itself: Python,
`termux-api`, `termux-services`, and whether the Termux:API **app** actually answers. It enrols with
the join key, writes the token to `$PREFIX/etc/serverstats-agent.env` (mode 600, never on the command
line), creates a runit service that takes a `termux-wake-lock`, and prints the `adb` commands below
without running them. Options: `--token` instead of `--join`, `--name`, `--interval 15`,
`--gps-interval 5`, `--buffer-hours 48`, `--no-gps`, `--ca-file`, `--uninstall`.
Logs go to `$PREFIX/var/log/sv/serverstats-agent/` (`svlogd`); in normal operation it writes one line
per connection change and backlog flush. Start, stop and check it with
`sv up|down|status serverstats-agent`.

**Three `adb` commands to run once**, from a computer with the phone connected and USB debugging on.
The installer prints them with the current values filled in; nothing works properly without the first one:

```sh
# 1. Android 8 throttles a background app's location to one fix per 10 minutes.
#    Append com.termux.api to whatever is already in the list (don't overwrite it):
adb shell settings get global location_background_throttle_package_whitelist
adb shell settings put global location_background_throttle_package_whitelist com.termux.api
# 2. The location permission, if you didn't grant it in the app:
adb shell pm grant com.termux.api android.permission.ACCESS_FINE_LOCATION
# 3. Keep Doze from suspending the agent:
adb shell dumpsys deviceidle whitelist +com.termux
adb shell dumpsys deviceidle whitelist +com.termux.api
```

If fixes start arriving about 10 minutes apart, the throttle whitelist isn't set: the agent logs a
warning and the host's Location card says so. To start at boot, install **Termux:Boot** and run it
once; the installer prints the one-line `~/.termux/boot/` script.

**What a phone reports.** Android 8 denies apps a lot of `/proc`, so the agent probes what it can read
at startup and sends only that. Missing numbers are left empty, never zero, and the dashboard hides
what the host can't measure.

- **CPU clock, not CPU usage.** `/proc/stat` is unreadable, so there is no real CPU utilisation: the
  CPU tile reads "—" and the overall Load meter leaves CPU out rather than counting it as idle.
  Instead the host page gets a **CPU clock** card: each core's current frequency as a share of its
  maximum, from `cpufreq`. That is what the governor is doing, which is a rough load proxy at best;
  it's hidden entirely if the clock never moves, because a constant 100% would say nothing.
- **Also unavailable:** load average (`/proc/loadavg`), disk I/O (`/proc/diskstats`) and
  `/proc/uptime`. Uptime comes from `CLOCK_BOOTTIME` instead. Memory, network bytes, per-core
  frequencies and storage are all readable and reported as usual.
- **Processes:** only Termux's own (about 30), so the **CPU · agent** tile and the process list cover
  the agent and anything else you run in Termux, not the phone.
- **Temperatures:** the battery, from `termux-battery-status`, plus every readable thermal zone. Their
  units are mixed (whole °C on some, thousandths on others) and some aren't temperatures at all, so
  each zone is converted on its own and anything implausible is dropped.
- **GPS:** latitude, longitude, altitude, accuracy, vertical accuracy, bearing, speed, provider and the
  fix's own time, sampled on its own loop about every 5 seconds and carried inside the normal report.
- **Battery** (percentage, charging state, health, temperature, current) and **cellular** (network
  type, operator, RSRP/RSRQ/SINR or dBm and bars), each about every 15 seconds. Wi-Fi if it's there.

**On the dashboard.** An Android host's page gains a **Location** card: the track on a map, the latest
position with its accuracy as a circle, a 30m/3h/24h/7d/30d range, how long ago the last fix was, and
**Download GPX** (for a mapping tool) and **Download CSV** (for a spreadsheet) for that range. Long
ranges are thinned evenly for drawing; the downloads and the stored track always have every fix. There
are tiles for battery and signal, history charts for battery charge, battery temperature and signal
strength, and battery, signal and time-since-last-fix on the overview card. Hosts that aren't Android
look exactly as they did.

**The map draws without any map tiles by default**: a scale bar and a grid in metres, so the page
fetches nothing from outside your server. For real tiles behind the track, set `map_tiles` (and the
attribution the provider asks for) in `config.yaml`:

```yaml
settings:
  map_tiles: https://tile.openstreetmap.org/{z}/{x}/{y}.png
  map_attribution: "© OpenStreetMap contributors"
```

For aerial imagery, set `map_satellite` as well and it is offered as a second layer. The
placeholders may be in any order, because imagery services commonly serve `{z}/{y}/{x}`:

```yaml
settings:
  map_satellite: https://server.arcgisonline.com/ArcGIS/rest/services/World_Imagery/MapServer/tile/{z}/{y}/{x}
  map_satellite_attribution: "Imagery © Esri"
```

The Location card then gains a **Map | Satellite | Plain** switch - only the layers you configured
get a button, so one setting gives you two choices and neither gives you none. The choice is
remembered in your browser, and **Plain** asks every tile host for nothing at all, including on a
fresh page load. With neither setting the switch isn't there, because there is nothing to switch to.
Each layer carries its own attribution, shown on the map while that layer is up.

**Zoom and pan** work on every backdrop, Plain included: the **−**, **+** and **Fit** buttons on the
map, drag to pan, double-click to zoom in, and `+` / `-` / `0` / arrow keys when the map has focus.
Scrolling the wheel over the map scrolls the page as usual - hold **Ctrl** (or **⌘**) while scrolling
to zoom instead, so a map never swallows the page. The view is kept across the 15-second refresh and
when you switch backdrop, and **Fit** (or `0`) returns to the whole track; changing host or time
range refits on its own. Zooming redraws from the track already loaded - only the tiled backdrops
then ask for new squares, and Plain still asks for nothing. On a touch screen a horizontal drag pans
and a vertical one scrolls the page, so use the buttons there.

Setting either adds **only** that origin to the page's `img-src`; nothing else about the
Content-Security-Policy changes, and a URL that isn't a plain `http(s)` template with `{z}/{x}/{y}`
in it is refused and logged. It also relaxes `Referrer-Policy` from `same-origin` to
`strict-origin-when-cross-origin`, because tile servers commonly refuse a request that carries no
`Referer` at all - OpenStreetMap's answer one with a "blocked" tile, so every square comes back as a
hazard stripe. Only the bare origin goes out (`https://stats.example.com`, never the path, so which
host you were looking at stays here), and the CSP means the tile host is the only place a
cross-origin request can go. With no tiles configured the policy is `same-origin`, exactly as before.
Think about it before you turn it on: every browser that opens the map asks the tile host for
the squares around the phone, so that host - and anything between - learns roughly where the phone is.
Your own tile server avoids that, and it is the only way to keep the map working with no internet
at all. Check each provider's terms, too, and satisfy yourself that they cover what you're doing:
OpenStreetMap's public tiles are not for heavy use, and imagery services differ widely in what they
permit. The examples above are illustrations, not a licence.

**Offline.** The phone is expected to lose signal, so it keeps **48 hours** of everything by default -
the GPS track included, not just the chart metrics - and sends it oldest first when it gets back, in
batches, while live reports continue so the dashboard shows it as online meanwhile. The buffer is
bounded by that time, not by a count, and every record carries an ID so a resend after a lost reply
can't store a fix twice. See [If the server is offline](#if-the-server-is-offline).

**Remote updates are off** on Android, as on Windows. To update, rerun the installer; it keeps the
host's token.

**Battery cost.** GPS every 5 seconds with a wake lock is heavy: expect a phone that is charging, or a
few hours on a J3's battery. `--gps-interval 30` or `--no-gps` cuts it down.

### Abnormalities

The **Abnormalities** card on a host's page lists things that are wrong or odd. The agent reports facts and the server decides what counts:

- **Journal errors** (Linux with systemd): errors (priority `err` and worse) are grouped by unit and message, with numbers, addresses and ids blanked so repeats group together (`connect to 10.0.0.5 failed` and `connect to 10.0.0.9 failed` are one thing). Seen 3 or more times it is a *repeated* error and counts towards the badge; a one-off is listed but doesn't. An error counts as current for an hour after it was last seen, and is forgotten after 30 days. Reading the journal needs the agent to be in the `systemd-journal` group, which the installer now sets up; on a host installed earlier the card says so, and rerunning the installer fixes it. SSH-mode hosts don't report journal errors.
- **Failed units**: anything `systemctl` lists as failed, until it isn't.
- **Network**: a physical port whose link went down, or dropped and came back between two reports (from the kernel's `carrier_changes` counter). A port that has always been down, like a spare one with no cable, is not abnormal.
- **Battery**: below 20% (critical below 10%) *and* discharging. Phones count too. A machine with no battery reports none, and one that is charging, full or "not charging" is never flagged.

**Muting.** The card has a mute button per kind for that host: use it for a server that is a laptop with a dead or removed battery, or a port you know flaps. Muted items are still recorded and listed (dimmed), so nothing is lost; they just stop counting towards the badge. Resolved items stay in the list for 30 days.

**Dismissing.** Each current warning has a **Dismiss** button (and there is **Dismiss all**). That hides it for 24 hours and takes it out of the badge count; after that it counts again if it is still happening. It is temporary and per warning, unlike muting, which is permanent and covers a whole kind. Tick **Show resolved and dismissed** to see dismissed warnings and **Restore** one early.

**Across the fleet.** `GET /api/abnormalities` lists abnormalities on every host at once, worst first (anything that needs attention, then by severity, then newest). Each item carries its `host` and an `attention` flag. Query options:

| Option | Default | |
|---|---|---|
| `status` | `attention` | `attention`: what the badges count (current, notable, not muted or dismissed). `current`: everything still the case, muted, dismissed and one-off journal errors included. `all`: resolved items too |
| `host` | every host | one host by name (404 if unknown) |
| `kind` | every kind | `journal`, `units`, `network` or `battery` |
| `min_severity` | none | `info`, `warning`, `error` or `critical`, and anything worse |
| `hours` | any time | only items last seen within this many hours |
| `limit` | 200 | 1 to 1000; `total` says how many matched before the limit |

The reply also has `attention` (host -> number of items needing attention). This endpoint is the one the [read-only API token](#read-only-api) opens, so an MCP server or a cron script can read it without going through Authentik.

### Temperatures

Hosts report their temperature sensors, and the host page shows them as a **Temperatures** card, a **Temperature** tile (the hottest CPU sensor, else the hottest sensor), and a history chart of that same number. Temperatures are shown in °F (agents report and the server stores °C). A reading turns amber within 18 °F of the sensor's own high or critical limit, and red at it (sensors with no limit: 176 °F and 194 °F). Hosts with sensors also get a **Temp** row on their card in the overview, with a last-hour sparkline on a fixed 32–212 °F scale. Temperature isn't part of the load. Hosts with no sensors (most VMs and containers) simply don't show any of this.

- **Linux:** read from `/sys/class/hwmon`, the same files `lm-sensors` uses, with no root and nothing to install: CPU (`coretemp`, `k10temp`, ARM SoCs), NVMe drives, AMD/Nouveau GPUs, motherboard and chipset sensors, Wi-Fi. SATA drive temperatures appear if the `drivetemp` kernel module is loaded. A CPU's individual cores are folded into one "hottest core" row, sensors that read 0 (ThinkPads report that for ones with nothing attached) are left out, and boards without hwmon sensors (most single-board computers) fall back to their thermal zones.
- **Windows:** without administrator rights Windows offers two things: the **ACPI thermal zones** (real, CPU-area temperatures on most laptops; fixed or unrelated values on many desktops; nothing on VMs), and the **temperature of NVIDIA GPUs**, read from the driver's `nvml.dll`, which also shows in the GPU card. CPU package and core temperatures, and drive temperatures, need a kernel driver (administrator rights), so they aren't included.
- **History** for temperature starts from when the server is updated; existing databases gain the column when it starts.

### If the server is offline

When the server can't be reached, agents keep measuring and hold on to their reports, then send them once it's back, so the history charts fill in instead of showing a gap. This needs agent 1.6.0 or newer talking to server 1.11 or newer.

- **What is kept:** only what the history charts use: CPU, memory, load, network, disk I/O and usage, task counts and the hottest temperature. The process list, Docker and GPU data are not kept, so the load peaks and "what was running" views have no detail for the outage, but the charts do. **On Android**, the GPS track, battery and cellular readings are kept as well - they're the data, not a chart - so an outage costs you nothing but the detail views.
- **How long:** 24 hours by default, 48 on Android. Change it with `SERVERSTATS_BUFFER_HOURS` or `--buffer-hours` (at most 48; `0` turns it off). When the limit is reached the oldest reports are dropped. The item cap is only a backstop; on Android it's raised so that the 48 hours, not a count, is what decides - 48 h of 15-second reports carrying a fix every 5 s is about 11,500 reports and 34,000 fixes.
- **Where:** in `backlog.jsonl` (readable only by the agent's user) in the agent's state directory on systemd and OpenRC hosts, or in the `spool` folder next to the agent on Windows and in Termux, so a restart or reboot doesn't lose it. Each report is one appended line, flushed to disk before the call returns, and the file is never rewritten in place: a phone that loses power mid-write loses at most the line it was writing, and that half-written line is skipped when the file is read back. If neither is available the reports are kept in memory only and are lost if the agent restarts.
- **While the server is away:** the agent still measures every interval, but retries the server less often (up to every 5 minutes), as it always has. When a report gets through, the saved ones follow, oldest first, a few hundred per report.
- **Only for an outage:** an agent buffers only if the server says it understands buffered reports, so an older server gets nothing extra. A refusal such as 401/403 (wrong token) or a redirect to a login page (the auth proxy isn't excluded for `/api/ingest`) is not treated as "offline": nothing is buffered, and the agent logs the problem as before. Timeouts, connection errors and 408, 425, 429 and 5xx answers (including a proxy's 502/503/504 while the server is down) count as offline.
- **Safe to resend:** the server only fills in history. Buffered reports never make a host look online and never replace its live data, reports that overlap existing history are skipped, and the agent's clock is corrected against the server's - though the raw device time and the fix's own time are stored alongside, never overwritten. GPS, battery and cellular readings are de-duplicated by their record ID instead of that overlap rule, which would otherwise throw away fixes taken seconds apart. Buffered reports go to the same `/api/ingest` address, so there's no new proxy rule to add.
- **Updating:** Linux hosts get 1.6.0 with **Update agents** after the server is updated; on Windows, rerun the installer (it also creates the `spool` folder).

### Updating agents

When the server has a newer agent than a host is running, the host's page shows **Update agent**, and the overview shows **Update agents (N)** for all of them. Updating the server (`git pull` plus `docker compose up -d --build`) is what makes a new agent version available. Windows agents don't take remote updates: rerun the Windows installer, which keeps the host's token.

- **How it works:** after you click, the server answers the host's next report with the new version and its SHA-256 hash. The agent downloads the code from the server, checks the hash, saves it in its own state directory (`/var/lib/serverstats-agent`) and restarts into it. It keeps running as the same unprivileged user.
- **Safety net:** the installed copy stays untouched. If an update fails to start three times in a row, the agent goes back to the installed version, won't retry that version, and the host page tells you it failed. Rerun the installer to retry.
- **The scan helper isn't updated this way.** It runs as root from the installed code on purpose, so a remote update can't change what runs with root. After a new version adds or changes the helper, rerun the install command on each host.
- **Only agents from 1.2.0 on can be updated this way.** Older agents, and SSH hosts, need the installer rerun once.
- **What you're trusting:** an agent that accepts updates runs whatever code the server gives it, so anyone who takes over the ServerStats server can run code on those hosts. On hosts installed with `--docker` that includes the Docker socket, which is root-equivalent. Install with `--no-updates` on hosts where that's not acceptable; the dashboard then says the host doesn't accept remote updates.

### SSH

SSH pull is for Linux hosts. Windows hosts use the push agent.

1. On the host, run the installer in SSH mode. **Add host → SSH** in the UI fills in the server's public key for you:
   ```sh
   curl -fsSL https://stats.example.com/api/agent/install.sh \
     | sudo sh -s -- --url https://stats.example.com --ssh-key 'ssh-ed25519 AAAA… serverstats'
   ```
   This installs the collector as `/usr/local/bin/serverstats-agent`, creates a `serverstats` user, and authorizes the key with:
   ```
   restrict,command="/usr/local/bin/serverstats-agent --once" ssh-ed25519 AAAA… serverstats
   ```
   Add `--ssh-from 10.0.0.5` to accept the key only from ServerStats' address. To set a host up by hand, write that same line yourself. The server's key is also in `/data/ssh/id_ed25519.pub` inside the container.
2. Add the host to `config/config.yaml` and restart ServerStats:
   ```yaml
     - name: pi
       mode: ssh
       address: 192.168.1.20
       user: serverstats
       # port: 22
       # interval: 15
   ```

**The key can only ever run the collector.** With `command=` in `authorized_keys`, sshd ignores whatever command the client asks for and runs the collector instead. `restrict` blocks port forwarding, SFTP, PTYs and `~/.ssh/rc`. ServerStats never sends code or asks for a shell: the only command it requests is a harmless `echo` marker. A correctly set-up host runs the collector instead and returns stats. A host whose key isn't locked down would run the `echo`, and ServerStats refuses to use it and shows how to fix it. So even someone who steals the server's key can't do anything on your hosts except read stats.

The host key is **trusted on first use** and pinned in `/data/known_hosts.json`. If it later changes, ServerStats refuses to connect and shows an error on the dashboard. You can pin a key up front with `host_key: "SHA256:…"` (get it with `ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub`).

### Disk usage scans

"Where did my disk space go?" Every push agent (1.8.0 and later, Linux and Windows) can scan a folder and show the result the way WizTree does. There is nothing to turn on: open a host's page, go to **Disk usage**, pick a folder (the host's mounts are suggested) and click **Scan**.

- **Only when you ask.** Nothing is scheduled and nothing runs in the background. The request goes out in the reply to the agent's next report (a few seconds), and the agent scans in a low-priority background thread while its normal reporting carries on. The page shows live progress and a **Cancel** button.
- **Every run is saved** until you delete it (pruning history leaves scans alone), so you can open any earlier run. The runs table shows how much each folder grew or shrank since the previous scan of the same folder. A host keeps up to 500 runs.
- **What you get:** a treemap you can click to zoom into folders, an expandable folder tree (% of parent, size on disk, file size, file count), the 1,000 largest files with a path filter, and totals per file type. Sizes are space on disk (allocated blocks, hard links counted once, symlinks never followed), like WizTree's *Allocated*. On Windows, which has no block count here, it is the size rounded up to 4 KiB clusters.
- **Names, sizes and dates only.** The agent never reads file contents, and never writes or deletes anything. It stays on the filesystem you pick unless you tick **Include other filesystems**, so `/proc`, `/sys` and network mounts are skipped by default.
- **Scans run as root, through a small helper.** Folders like `/root` and `/var/lib/docker` are where the space often hides, and the unprivileged agent can't open them. So on Linux, `install.sh` also sets up `serverstats-scan`: a separate service that does the scanning as root, with only the capability to read directories and files (not to write or change anything), a read-only filesystem, no network, a 512 MiB memory limit and idle I/O priority (all of that is systemd; on OpenRC it is a plain root service, with `no_new_privs`, and hasn't been tested on a real OpenRC host). The agent itself stays unprivileged and just asks it over a Unix socket that only the agent's group can reach. The helper never opens a file: it reads names, sizes and dates. It always runs the installed, root-owned code, never a [remote update](#updating-agents), so **the helper is installed or updated by re-running the install command on the host, not from the dashboard.** Where there's no helper (not yet reinstalled, `--no-root-scan`, Windows), the agent scans as itself: folders it can't open are counted and listed as unreadable rather than hidden, the page says the scan ran without root access, and it says when the filesystem reports noticeably more used space than was found. On Windows the scan runs as the agent's own account.
- **Safeguards so a scan can't hurt the host:** it runs at low CPU priority and pauses while the host's load is high; it caps its own memory by folding small items into "smaller items" when a filesystem is huge (totals stay exact) and stops with an error if its memory still grows past a limit; hard-link tracking, open-folder depth and run time (2 hours) are all capped; the result is trimmed to fit the 4 MiB ingest limit; one scan runs per host at a time; and a request an agent never picks up, or a scan that goes quiet, is marked failed after 10 minutes. The helper adds its own hard limits (systemd's memory cap kills it, not the host's other services, and it is the kernel's first choice if memory runs out) and takes one scan at a time.
- **SSH hosts and agents older than 1.8.0** can't scan: the SSH key is locked to a fixed read-only probe, and old agents need an [update](#updating-agents).
- **No new proxy rule.** Requests, progress and results all use the existing `/api/ingest` address.
- **What a compromised server could do with this:** ask an agent to list names, sizes and dates of any folder on the host, **including folders only root can open, wherever the scan helper is installed.** (The same goes for anything running as the agent's user, such as code pushed by a remote update, because it can reach the helper's socket.) It still can't read file contents, change anything, or run code through the helper. Install with `--no-root-scan` to keep scans limited to what the agent's own user can see.

### Docker and compose stacks

On hosts with Docker, the host's page has a **Docker** section. Turn it on with **Turn on Docker stats** (and off again the same way); the agent picks up the change on its next report. It shows how much of the host's CPU, memory, disk I/O, network and disk space each compose stack uses, and you can expand each stack into its containers. Install with `--docker` to have it on from the start.

- **The agent never gets Docker access itself.** Reading the Docker socket is root-equivalent, and an agent that accepts remote updates runs code the server provides, so on Docker hosts the installer adds a small separate service, `serverstats-docker`, whose user is in the `docker` group. It only ever sends three fixed, read-only requests to Docker (`GET /containers/json`, `GET /containers/<id>/json`, `GET /system/df`) and hands the agent a minimal list: names, compose project/service, image, status, PID and volume names (no other labels, environment or config). Its socket is readable only by the agent's group, and it always runs the installed, root-owned code, never a remote update. `--no-docker` skips it.
- **The scan helper is the one part that runs as root, and it can only read.** Disk usage scans need to see folders only root can open, so the installer adds `serverstats-scan` (see [Disk usage scans](#disk-usage-scans)). Its systemd unit grants it just `CAP_DAC_READ_SEARCH`, mounts the filesystem read-only, gives it no network, and caps its memory and tasks. It handles one request type from the agent's group (scan this absolute path), validates it, and always runs the installed code, never a remote update. `--no-root-scan` skips it.
- **Usage comes from the kernel.** CPU, memory and I/O are read from each container's cgroup, the same numbers `docker stats` uses, without its per-container delay.
- **Disk space** is each container's writable layer plus its volumes (bind mounts aren't counted), measured every 15 minutes.
- **Hosts installed before 1.4.0** need the installer rerun once to get the helper (the dashboard says so). The toggle works from then on.
- **systemd hosts installed with 1.4.0** can crash-loop with `status=217/USER`. The unit's `DynamicUser=` clashed with the `serverstats-agent` group that the installer created. Rerun the current installer (1.4.1 or later) to fix it. It switches the unit to a static `serverstats-agent` user, and systemd moves the state directory over by itself. Rerunning it is also safe on hosts you already patched by hand.
- **SSH mode:** `--docker` adds the `serverstats` user to the `docker` group so the collector can list containers; its key is still locked to the collector.
- Per-container disk I/O needs cgroup v2 (the default on current distros). On cgroup v1 hosts it shows 0, as it does in `docker stats`.

## Putting it behind Authentik

The UI and its API sit behind Authentik. These six exact paths **must bypass** Authentik, because agents authenticate with their own per-host tokens or the join key:

| Path | Purpose |
|---|---|
| `/api/ingest` | agents POST their stats here (bearer token required) |
| `/api/enroll` | new agents join here (join key required) |
| `/api/agent/serverstats_agent.py` | agent download, used by the installer |
| `/api/agent/install.sh` | installer download (Linux) |
| `/api/agent/install.ps1` | installer download (Windows) |
| `/healthz` | health check |

If your agents can reach ServerStats on your LAN, you can also point them at an internal address instead. Nothing else changes.

### 1. Authentik

1. **Applications → Providers → Create → Proxy Provider**
   - Mode: **Forward auth (single application)**. **Proxy** mode also works if you want Authentik's outpost to be the reverse proxy.
   - External host: `https://stats.example.com`
   - Under *Advanced protocol settings → Unauthenticated Paths*, add:
     ```
     ^/api/ingest$
     ^/api/enroll$
     ^/api/agent/serverstats_agent\.py$
     ^/api/agent/install\.sh$
     ^/api/agent/install\.ps1$
     ^/healthz$
     ```
2. **Applications → Create**: name it ServerStats, select the provider, and optionally restrict it to a group via *Policy / Group bindings*.
3. **Outposts**: add the application to your outpost (e.g. the embedded outpost).

Authentik passes the signed-in user in the `X-authentik-username` header. ServerStats shows it in the top bar and rejects UI/API requests without it (`require_auth_header`).

### 2. Reverse proxy

<details>
<summary><b>Traefik</b> (Docker labels)</summary>

Attach ServerStats to Traefik's network instead of publishing a port:

```yaml
services:
  serverstats:
    build: .
    restart: unless-stopped
    volumes:
      - ./config:/config:ro
      - serverstats-data:/data
    networks: [proxy]
    labels:
      - traefik.enable=true
      - traefik.http.routers.serverstats.rule=Host(`stats.example.com`)
      - traefik.http.routers.serverstats.entrypoints=websecure
      - traefik.http.routers.serverstats.tls.certresolver=letsencrypt
      - traefik.http.routers.serverstats.middlewares=authentik@docker
      - traefik.http.services.serverstats.loadbalancer.server.port=8080
networks:
  proxy:
    external: true
volumes:
  serverstats-data:
```

If you don't already have an `authentik` forward-auth middleware, define one (e.g. on the Authentik server container):

```yaml
      - traefik.http.middlewares.authentik.forwardauth.address=http://authentik-server:9000/outpost.goauthentik.io/auth/traefik
      - traefik.http.middlewares.authentik.forwardauth.trustForwardHeader=true
      - traefik.http.middlewares.authentik.forwardauth.authResponseHeaders=X-authentik-username,X-authentik-groups,X-authentik-email,X-authentik-name,X-authentik-uid
```

You also need a router for `/outpost.goauthentik.io/` on the same host pointing to Authentik, as described in [Authentik's Traefik docs](https://docs.goauthentik.io/docs/add-secure-apps/providers/proxy/server_traefik).
</details>

<details>
<summary><b>nginx</b></summary>

```nginx
server {
    listen 443 ssl;
    http2 on;
    server_name stats.example.com;
    # ssl_certificate / ssl_certificate_key ...

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-Proto $scheme;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        auth_request /outpost.goauthentik.io/auth/nginx;
        error_page 401 = @goauthentik_proxy_signin;
        auth_request_set $auth_cookie $upstream_http_set_cookie;
        add_header Set-Cookie $auth_cookie;
        auth_request_set $authentik_username $upstream_http_x_authentik_username;
        proxy_set_header X-authentik-username $authentik_username;
    }

    location /outpost.goauthentik.io {
        proxy_pass http://authentik-server:9000/outpost.goauthentik.io;
        proxy_set_header Host $host;
        proxy_set_header X-Original-URL $scheme://$http_host$request_uri;
        add_header Set-Cookie $auth_cookie;
        auth_request_set $auth_cookie $upstream_http_set_cookie;
        proxy_pass_request_body off;
        proxy_set_header Content-Length "";
    }

    location @goauthentik_proxy_signin {
        internal;
        add_header Set-Cookie $auth_cookie;
        return 302 /outpost.goauthentik.io/start?rd=$scheme://$http_host$request_uri;
    }
}
```
</details>

For Caddy, Nginx Proxy Manager, and others, follow [Authentik's proxy provider docs](https://docs.goauthentik.io/docs/add-secure-apps/providers/proxy/). ServerStats needs nothing special beyond the unauthenticated paths above.

## Read-only API

Scripts and MCP servers that can't sign in through Authentik can read `GET /api/abnormalities` with a read-only token. Put one in `.env` next to `docker-compose.yml` and recreate the container:

```sh
echo "SERVERSTATS_API_TOKEN=$(openssl rand -hex 32)" >> .env && chmod 600 .env
docker compose up -d
curl -s -H "Authorization: Bearer <the token>" http://127.0.0.1:8080/api/abnormalities
```

The token opens only the GET endpoints listed in `READ_TOKEN_PATHS` in `server/app/main.py` (today just `/api/abnormalities`), never the rest of the UI API, and is compared in constant time. With no token set (the default) none is accepted. Tokens shorter than 32 characters are ignored with a warning in the log.

## Security notes

**Where code can come from:**
- **Remote updates are the one deliberate exception.** A Linux agent that accepts them (the default) runs agent code the server provides when you click Update, so the server is trusted with code on those hosts. Windows and Android agents never accept them. Install with `--no-updates` to opt a host out; see [Updating agents](#updating-agents). Update requests need the SSO header and a custom request header, so another site can't trigger one through your browser.
- Apart from updates, the **agent** only sends data, plus the on-demand [disk usage scans](#disk-usage-scans) a signed-in user requests: the server's reply can name a folder to list (names, sizes and dates, read-only), which the agent validates before it walks it. Where the scan helper is installed, that walk is done by the helper as root and can include folders only root can open. It doesn't interpret anything else the server returns, and it refuses HTTP redirects, so the token can't be bounced elsewhere.
- In **SSH mode** the key is locked to the collector (see above), and ServerStats refuses hosts where it isn't.
- The **server** never executes, evaluates or unpickles anything. The config is read with `yaml.safe_load`, SQL is parameterized, and host data is validated against a strict schema. A test checks the server code for exec paths.
- **Install time is the exception.** `curl … | sudo sh` (and the PowerShell command on Windows) trusts whoever serves the installer at that moment. The files come from the read-only container image, but for the strongest guarantee, install from a git checkout you've reviewed (`sudo ./agent/install.sh …`, or `.\agent\install.ps1 …` on Windows).

Also:

- **Don't expose port 8080 directly.** The SSO check trusts the `X-authentik-username` header, which is only meaningful when every request comes through your proxy. The compose file binds to `127.0.0.1`; with Traefik, use a Docker network and no published port.
- Agent tokens are compared in constant time. Ingest payloads are capped at 4 MiB and normalized to a strict schema: that includes a phone's position, battery and cellular readings, which are range-checked (latitude −90..90, longitude −180..180, accuracy ≥ 0 and so on), capped in length and in number per request. A reading that fails is dropped with a logged reason and still counts as received, so one bad record can't wedge a backlog. Everything from hosts (process names, command lines) is rendered as text, never HTML. The UI sends a strict Content-Security-Policy; the only things that can widen it are `settings.map_tiles` and `settings.map_satellite`, each adding one named tile origin to `img-src` and relaxing `Referrer-Policy` to `strict-origin-when-cross-origin` so that origin will serve the tiles (see [Android / Termux hosts](#android--termux-hosts)).
- The UI only changes things through a few buttons: updating agents, the Docker and GPU switches, removing a host, **Prune**, and making a new join key.
- **In Termux** the agent's token lives in `$PREFIX/etc/serverstats-agent.env`, mode 600, readable only by the Termux user; it is never passed on the command line, where `ps` would show it. The enrolment join key is passed to the installer's Python through the environment for the same reason.
- **On Windows** the agent's token lives in `%LOCALAPPDATA%\ServerStats\agent.env`, readable only by you and administrators. With `-Service` it is in `C:\ProgramData\ServerStats`, where only administrators and SYSTEM can change it and the unprivileged `LOCAL SERVICE` account that runs the agent can read it.
- The app runs as a non-root user (uid 10001) with no capabilities, `no-new-privileges`, and a read-only root filesystem. A startup script runs as root only long enough to make the bind-mounted `config` folder writable for that user (the only capabilities it's given are `CHOWN`, `SETUID` and `SETGID`), then drops to it for good. Persistent state lives in the `/data` volume: the SQLite DB, the join key, the SSH key, and pinned host keys.

## Configuration

See [`config.example.yaml`](config.example.yaml) for all options: offline threshold, SSH poll interval, process cap, auth header, and the optional `map_tiles` / `map_satellite` layers for the GPS map.

| Env var | Default | |
|---|---|---|
| `SERVERSTATS_CONFIG` | `/config/config.yaml` | config file path (generated if missing) |
| `SERVERSTATS_REQUIRE_AUTH_HEADER` | unset | `false` turns the SSO header check off (LAN tests), overriding the config |
| `SERVERSTATS_DATA` | `/data` | SQLite DB, SSH key, `known_hosts.json` |
| `SERVERSTATS_API_TOKEN` | unset | the [read-only API](#read-only-api) token (overrides `settings.api_token`) |

To keep `/data` in a host folder too, swap the volume for a bind mount such as `./data:/data`. The startup script makes it writable as well.

## Development

```sh
cd server
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
pytest

# run locally without a proxy
mkdir -p ../data
printf 'settings:\n  require_auth_header: false\nhosts: []\n' > ../data/config.yaml
SERVERSTATS_CONFIG=../data/config.yaml SERVERSTATS_DATA=../data uvicorn app.main:app --reload --port 8080
```

`python3 agent/serverstats_agent.py --once` prints a single sample, which is handy for checking what a host reports.

Layout:

```
agent/serverstats_agent.py   collector + push agent (stdlib only)
agent/install.sh             installer: systemd or OpenRC agent service, or locked SSH access
agent/install.ps1            installer for Windows: runs as you from sign-in, or as a boot-time service (-Service)
server/app/main.py           FastAPI app: UI API, agent ingest, auth gate
server/app/ssh_poller.py     SSH pull mode (asyncssh): forced-command check, host key pinning
server/app/store.py          latest samples + tiered SQLite history (raw / 5 min / 1 h), saved disk scans
server/app/schema.py         payload normalization (reports and disk scan results)
server/app/static/           the UI (plain HTML/CSS/JS, no build step); scan.js is the disk usage view
```
