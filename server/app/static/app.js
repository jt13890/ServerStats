'use strict';

// All data shown here (host names, process names, command lines...) comes
// from monitored machines and is untrusted: it only ever reaches the DOM via
// textContent / text nodes, never innerHTML.

const SVGNS = 'http://www.w3.org/2000/svg';
const $ = (sel, root = document) => root.querySelector(sel);

const state = {
  meta: null,
  hosts: [],
  skew: 0,                       // server clock minus browser clock, seconds
  timers: [],
  ticks: [],
  range: loadPref('range', 1),   // history hours
  hostFilter: '',
  proc: { sortKey: 'cpu', sortDir: -1, filter: '', limit: 50, paused: false },
};

// -- small helpers -------------------------------------------------------

function loadPref(key, fallback) {
  try {
    const v = localStorage.getItem('serverstats.' + key);
    return v == null ? fallback : JSON.parse(v);
  } catch { return fallback; }
}
function savePref(key, value) {
  try { localStorage.setItem('serverstats.' + key, JSON.stringify(value)); } catch { /* ignore */ }
}

function h(tag, props, ...kids) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') e.className = v;
    else if (k === 'text') e.textContent = v;
    else if (k.startsWith('on')) e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, v === true ? '' : v);
  }
  for (const kid of kids.flat()) {
    if (kid != null && kid !== false) e.append(kid instanceof Node ? kid : String(kid));
  }
  return e;
}

function svg(tag, attrs) {
  const e = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(attrs || {})) e.setAttribute(k, v);
  return e;
}

const UNITS = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
function fmtBytes(n) {
  if (n == null || !isFinite(n)) return '—';
  let i = 0;
  while (Math.abs(n) >= 1024 && i < UNITS.length - 1) { n /= 1024; i++; }
  return (i === 0 || n >= 100 ? Math.round(n) : n.toFixed(1)) + ' ' + UNITS[i];
}
// Agents report and the server stores °C; the dashboard shows °F.
const cToF = (c) => c * 9 / 5 + 32;
const fmtF = (f) => (f == null || !isFinite(f) ? '—' : `${(+f).toFixed(1)} °F`);
const fmtTemp = (c) => (c == null || !isFinite(c) ? '—' : fmtF(cToF(+c)));  // takes °C
// The sensor worth a headline: the hottest CPU one, else the hottest of any.
const hottest = (temps) => {
  const cpu = (temps || []).filter((t) => t.kind === 'cpu');
  return (cpu.length ? cpu : temps || []).reduce((a, t) => (!a || t.temp > a.temp ? t : a), null);
};
// How worrying a sensor's reading is: against its own limit when it has one, else the usual comfort range.
const tempLevel = (t) => {
  const limit = t.crit != null ? t.crit : t.high;
  if (limit != null) return t.temp >= limit ? 'full' : t.temp >= limit - 10 ? 'warning' : '';
  return t.temp >= 90 ? 'full' : t.temp >= 80 ? 'warning' : '';
};
// Names the way people sort them: TTS2 before TTS10.
const byName = (a, b) => a.localeCompare(b, undefined, { numeric: true, sensitivity: 'base' });
const fmtRate = (n) => (n == null || !isFinite(n) ? '—' : fmtBytes(n) + '/s');
function fmtPct(n) {
  if (n == null || !isFinite(n)) return '—';
  return (n < 10 ? n.toFixed(1) : Math.round(n)) + '%';
}
function fmtNum(n) { return n == null ? '—' : Number(n).toLocaleString(); }
function fmtDuration(sec) {
  if (sec == null || !isFinite(sec)) return '—';
  const d = Math.floor(sec / 86400), hr = Math.floor((sec % 86400) / 3600), m = Math.floor((sec % 3600) / 60);
  if (d) return `${d}d ${hr}h`;
  if (hr) return `${hr}h ${m}m`;
  return `${m}m`;
}
function fmtAgo(sec) {
  if (sec == null || !isFinite(sec)) return 'never';
  if (sec < 5) return 'just now';
  if (sec < 60) return `${Math.round(sec)}s ago`;
  if (sec < 3600) return `${Math.round(sec / 60)}m ago`;
  if (sec < 86400) return `${Math.round(sec / 3600)}h ago`;
  return `${Math.round(sec / 86400)}d ago`;
}
function fmtClock(ts, withDate) {
  const d = new Date(ts * 1000);
  const time = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });
  return withDate ? d.toLocaleDateString([], { month: 'short', day: 'numeric' }) + ' ' + time : time;
}
function fmtStarted(ts) {
  if (!ts) return '—';
  const age = serverNow() - ts;
  if (age < 86400) return fmtClock(ts, false);
  return new Date(ts * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' });
}
const serverNow = () => Date.now() / 1000 + state.skew;

// -- phones (Android hosts) -------------------------------------------------
const isPhone = (host) => host && host.platform === 'android';
const fmtDbm = (n) => (n == null || !isFinite(n) ? '—' : `${Math.round(n)} dBm`);
// The usual LTE reading of RSRP, which is also how Android's own 0-4 level
// splits it: anything at -85 and up is as good as it gets.
const SIGNAL_STEPS = [[-85, 'Excellent'], [-95, 'Good'], [-105, 'Fair'], [-115, 'Poor']];
const signalWords = (dbm) => (dbm == null ? 'No signal' : (SIGNAL_STEPS.find(([d]) => dbm >= d) || [0, 'No signal'])[1]);
// Bars out of 4, from the level the radio reported or else from the dBm.
function signalBars(cell) {
  if (!cell) return null;
  if (cell.level != null && isFinite(cell.level)) return Math.round(cell.level);
  if (cell.dbm == null) return null;
  const i = SIGNAL_STEPS.findIndex(([d]) => cell.dbm >= d);
  return i < 0 ? 0 : 4 - i;
}
const fmtSignal = (cell) => {
  const bars = signalBars(cell);
  if (cell && cell.dbm != null) return fmtDbm(cell.dbm);
  return bars == null ? '—' : `${bars}/4`;
};
const CHARGING = new Set(['CHARGING', 'FULL']);
const isCharging = (b) => !!(b && CHARGING.has(String(b.status || '').toUpperCase()));
const fmtBattery = (b) => (b && b.percent != null ? `${Math.round(b.percent)}%` : '—');
// Distance, the way someone reading a map wants it.
const fmtMetres = (m) => {
  if (m == null || !isFinite(m)) return '—';
  if (m < 1000) return `${m < 10 ? m.toFixed(1) : Math.round(m)} m`;
  return `${(m / 1000).toFixed(m < 10000 ? 2 : 1)} km`;
};
const fmtLatLon = (lat, lon) => `${lat.toFixed(6)}, ${lon.toFixed(6)}`;
const fmtSpeed = (mps) => (mps == null || !isFinite(mps) ? '—' : `${(mps * 3.6).toFixed(1)} km/h`);
const level = (pct) => (pct >= 90 ? 'critical' : pct >= 75 ? 'warning' : 'normal');

function fullestDisk(host) {
  return (host.disks || []).reduce((a, d) => (!a || d.percent > a.percent ? d : a), null);
}

// -- data fetching ---------------------------------------------------------

async function api(path) {
  let res;
  try {
    res = await fetch(path, { headers: { Accept: 'application/json' }, credentials: 'same-origin' });
  } catch (e) {
    connectionLost(true);
    throw e;
  }
  const json = (res.headers.get('content-type') || '').includes('application/json');
  // An expired SSO session typically shows up as a redirect to the login page.
  if (res.status === 401 || res.redirected || (res.ok && !json)) {
    connectionLost(true);
    throw new Error('not authenticated');
  }
  connectionLost(false);
  if (!res.ok) {
    const err = new Error(`HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return res.json();
}

// State-changing requests carry this header; the server refuses them without
// it, which stops other sites from triggering them via a signed-in browser.
async function apiPost(path, body) {
  const headers = { Accept: 'application/json', 'X-ServerStats-Action': '1' };
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  const res = await fetch(path, {
    method: 'POST',
    headers,
    credentials: 'same-origin',
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  const reply = await res.json().catch(() => ({}));
  if (!res.ok) throw new Error(reply.detail || `HTTP ${res.status}`);
  return reply;
}

function connectionLost(lost) {
  $('#conn-banner').hidden = !lost;
}

function every(ms, fn) {
  const tick = async () => {
    if (document.hidden) return;
    try { await fn(); } catch (e) { console.warn(e); }
  };
  tick();
  state.ticks.push(tick);
  state.timers.push(setInterval(tick, ms));
}
function clearTimers() {
  state.timers.forEach(clearInterval);
  state.timers = [];
  state.ticks = [];
}

async function refreshHosts() {
  const before = Date.now() / 1000;
  state.hosts = await api('/api/hosts');
  if (state.hosts.length) state.skew = state.hosts[0].server_time - before;
  const online = state.hosts.filter((x) => x.status === 'online').length;
  $('#fleet-summary').textContent = state.hosts.length ? `${online} of ${state.hosts.length} hosts online` : '';
}

// -- shared widgets ----------------------------------------------------------

const STATUS_LABEL = { online: 'Online', offline: 'Offline', error: 'Error', pending: 'Waiting for data' };
function setStatus(elm, status) {
  elm.dataset.status = status;
  $('.status-label', elm).textContent = STATUS_LABEL[status] || status;
}

// `trend` (optional): [{t, v}] percentages to draw as a sparkline above the bar.
// `valueText` (optional): replaces the percentage shown next to the bar.
// `opts` (optional): `fmt` formats the trend's range in the tooltip (default: percent),
// `level` overrides the bar's color level (normal / warning / critical).
function meter(label, pct, title, trend, valueText, opts = {}) {
  const fill = h('div', { class: 'meter-fill', 'data-level': opts.level || level(pct || 0) });
  fill.style.width = Math.max(0, Math.min(100, pct || 0)) + '%';
  const track = h('div', {
    class: 'meter-track', role: 'meter', 'aria-valuemin': 0, 'aria-valuemax': 100,
    'aria-valuenow': pct == null ? 0 : pct, 'aria-label': label || title,
  }, fill);
  let middle = track;
  if (trend) {
    const vals = trend.map((p) => p.v);
    const fmt = opts.fmt || fmtPct;
    if (vals.length) title += ` · last hour ${fmt(Math.min(...vals))}–${fmt(Math.max(...vals))}`;
    middle = h('div', { class: 'meter-viz' }, sparkline(trend), track);
  }
  return h('div', { class: 'meter', title },
    label != null && h('span', { class: 'meter-label', text: label }),
    middle,
    h('span', { class: 'meter-value', text: valueText || fmtPct(pct) }));
}

// Overall load (see load_of on the server): Sandpiper's volume as a
// percentage, 100 * (1 - (1-cpu)(1-mem)(1-disk)), so it's 100% when
// something is maxed out. Drawn as one bar split into a colored segment per
// resource, so it's clear what drives it.
const LOAD_PARTS = [
  ['cpu', 'CPU', 'CPU'], ['mem', 'Memory', 'memory'], ['disk_util', 'Disk I/O', 'disk I/O'],
];
// Load levels: 90% and up is a warning, 100% (something maxed out) is full.
const loadLevel = (load) => (load == null ? null : load >= 99.5 ? 'full' : load >= 89.5 ? 'warning' : null);
const LEVEL_LABEL = { full: '⚠ Full', warning: '⚠ Warning' };
const levelClass = (load) => (loadLevel(load) ? ` is-${loadLevel(load)}` : '');
const levelBadge = (load) => (loadLevel(load) ? h('span', { class: `level-badge${levelClass(load)}`, text: LEVEL_LABEL[loadLevel(load)] }) : null);
const LOAD_EXPLAINED = "Load combines CPU, memory and disk I/O the way Sandpiper's \"volume\" does: "
  + '100% × (1 − (1−CPU)(1−memory)(1−disk)). The busier any of them, the higher it goes, faster when several are busy, '
  + "and it's 100% (full) when one is maxed out. 90% and up is a warning. Storage isn't counted.";
// Each resource's share of the load, as a percentage of it.
const shareOf = (part, load) => (load > 0 ? (100 * (part || 0)) / load : 0);
const topPart = (parts) => LOAD_PARTS.filter(([k]) => parts[k] > 0).sort((a, b) => parts[b[0]] - parts[a[0]])[0];

function loadTrack(parts, label, load) {
  const lvl = loadLevel(load);
  const track = h('div', {
    class: 'meter-track load-track' + levelClass(load), role: 'meter', 'aria-valuemin': 0,
    'aria-valuemax': 100, 'aria-valuenow': load == null ? 0 : load,
    'aria-label': lvl ? `${label}, ${lvl}` : label,
  });
  for (const [k] of LOAD_PARTS) {
    if (!(parts && parts[k] > 0)) continue;
    const seg = h('div', { class: 'load-seg', 'data-part': k });
    seg.style.width = Math.min(100, parts[k]) + '%';
    track.append(seg);
  }
  return track;
}

function fmtSpan(hours) {
  if (hours >= 24) return `${Math.floor(hours / 24)}d` + (Math.round(hours % 24) ? ` ${Math.round(hours % 24)}h` : '');
  return hours >= 1 ? `${Math.round(hours)}h` : `${Math.max(1, Math.round(hours * 60))} min`;
}

// `kind`: 'avg' (3-day average) or 'high' (the busiest 1% of the past week).
function loadMeter(score, kind) {
  const high = kind === 'high';
  const full = high ? 167.5 : 71.5; // hours in the window, give or take a slot
  const [label, sub] = high ? ['1% high', 'past 7 days'] : ['Load', '3-day avg'];
  let caption = 'Not enough data yet';
  let title = high ? 'Peak load: not enough history yet.' : 'Overall load: not enough history yet.';
  if (score) {
    const top = topPart(score.parts);
    caption = top && score.load >= 1 ? `Mostly ${top[2]}` : 'Idle';
    if (loadLevel(score.load)) caption = `${LEVEL_LABEL[loadLevel(score.load)]} · ${top[2]}`;
    if (score.hours < full) caption += ` · ${fmtSpan(score.hours)}`; // newer hosts: say how much data this is
    const span = score.hours < full ? fmtSpan(score.hours) : high ? '7 days' : '3 days';
    title = (high
      ? `Peak load: the busiest 1% of the past ${span} (the top ${score.slots} five-minute stretches, `
        + `${fmtSpan(score.slots / 12)} in all), averaged. Open the host to see what caused it.\n`
      : `Overall load, averaged over the past ${span}. `) + LOAD_EXPLAINED + '\n'
      + ({ full: 'Full: something is maxed out.\n', warning: 'Warning: 90% or more.\n' }[loadLevel(score.load)] || '')
      + LOAD_PARTS.map(([k, name]) => `${name}: ${fmtPct(shareOf(score.parts[k], score.load))} of it`
        + (score.avg ? ` (average ${fmtPct(score.avg[k])} used)` : '')).join('\n');
  }
  return h('div', { class: 'meter meter-load', title },
    h('span', { class: 'meter-label' }, label, h('small', { text: sub })),
    h('div', { class: 'meter-viz' }, h('span', { class: 'load-caption', text: caption }),
      loadTrack(score && score.parts, high ? 'Peak load, past week' : 'Overall load', score && score.load)),
    h('span', { class: 'meter-value' + (score ? levelClass(score.load) : ''), text: score ? fmtPct(score.load) : '—' }));
}

// Last-hour trend on a fixed 0-100% scale, so hosts compare honestly.
function sparkline(points) {
  const W = 120, H = 22;
  const x1 = serverNow(), x0 = x1 - 3600;
  const X = (t) => ((t - x0) / (x1 - x0)) * W;
  const Y = (v) => H - 1 - (Math.max(0, Math.min(100, v)) / 100) * (H - 2);
  const root = svg('svg', { class: 'spark', viewBox: `0 0 ${W} ${H}`, preserveAspectRatio: 'none', 'aria-hidden': 'true' });
  const pts = points.filter((p) => p.t >= x0);
  if (!pts.length) return root;
  const gap = Math.max(180, 3 * cadence(pts.map((p) => p.t)));
  let line = '', area = '', seg = [];
  const flush = () => {
    if (!seg.length) return;
    const xs = seg.map((p) => X(p.t).toFixed(1));
    const ys = seg.map((p) => Y(p.v).toFixed(1));
    line += 'M' + xs.map((x, i) => `${x},${ys[i]}`).join('L') + (seg.length === 1 ? 'h1' : '');
    area += `M${xs[0]},${H}L` + xs.map((x, i) => `${x},${ys[i]}`).join('L') + `L${xs[xs.length - 1]},${H}Z`;
    seg = [];
  };
  pts.forEach((p, i) => {
    if (i && p.t - pts[i - 1].t > gap) flush();
    seg.push(p);
  });
  flush();
  root.append(svg('path', { class: 'spark-area', d: area }), svg('path', { class: 'spark-line', d: line, 'vector-effect': 'non-scaling-stroke' }));
  return root;
}

function tile(label, value, sub) {
  return h('div', { class: 'tile' },
    h('div', { class: 'tile-label', text: label }),
    h('div', { class: 'tile-value', text: value }),
    sub && h('div', { class: 'tile-sub', text: sub }));
}

function subline(host) {
  const parts = [
    host.description,
    isPhone(host) ? ((host.android || {}).device || 'Android') : host.os,
    host.cpu && `${host.cpu.count} cores`,
    host.memory && `${fmtBytes(host.memory.total)} RAM`,
  ].filter(Boolean);
  if (parts.length) return parts.join(' · ');
  return host.mode === 'ssh' ? `SSH ${host.target}` : 'Agent · waiting for first report';
}

// -- overview ----------------------------------------------------------------

function renderOverview() {
  document.title = 'ServerStats';
  const app = $('#app');
  app.replaceChildren($('#tpl-overview').content.cloneNode(true));
  const grid = $('#host-grid');
  const cards = new Map();

  const filter = $('#host-filter');
  filter.value = state.hostFilter;
  filter.addEventListener('input', () => { state.hostFilter = filter.value; draw(); });

  const updateBtn = $('#update-all');
  const updateNote = $('#update-all-note');
  const updatable = () => state.hosts.filter((x) => x.mode === 'agent' && x.update_available && x.updates && !x.update_pending
    && !(state.meta && x.update_failed === state.meta.agent_version));
  updateBtn.addEventListener('click', async () => {
    const list = updatable();
    const version = state.meta ? state.meta.agent_version : 'the latest version';
    if (!list.length || !confirm(`Update ${list.length} agent${list.length > 1 ? 's' : ''} to ${version}?\n\n`
      + `${list.map((x) => x.name).join(', ')}\n\nThey will download and run the agent code this server provides.`)) return;
    updateBtn.disabled = true;
    try {
      const r = await apiPost('/api/update-agents');
      const skipped = Object.keys(r.skipped || {});
      updateNote.textContent = `Update requested for ${r.queued.length}` + (skipped.length ? `; skipped ${skipped.join(', ')}` : '');
      await refreshHosts();
      draw();
    } catch (e) {
      updateNote.textContent = `Update failed: ${e.message}`;
    } finally {
      updateBtn.disabled = false;
    }
  });

  function draw() {
    // A refresh that finishes after navigating away has nothing to draw into.
    if (!document.body.contains(grid)) return;
    const q = state.hostFilter.trim().toLowerCase();
    $('#empty').hidden = state.hosts.length > 0;
    const n = updatable().length;
    updateBtn.hidden = n === 0;
    updateBtn.textContent = `Update agents (${n})`;
    const seen = new Set();
    [...state.hosts].sort((a, b) => byName(a.name, b.name)).forEach((host, i) => {
      let card = cards.get(host.name);
      if (!card) {
        card = $('#tpl-card').content.firstElementChild.cloneNode(true);
        cards.set(host.name, card);
      }
      updateCard(card, host, trendFor(host.name));
      card.hidden = !!q && ![host.name, host.hostname, host.os, host.description, host.target]
        .some((x) => x && x.toLowerCase().includes(q));
      if (grid.children[i] !== card) grid.insertBefore(card, grid.children[i] || null);
      seen.add(host.name);
    });
    for (const [name, card] of cards) {
      if (!seen.has(name)) { card.remove(); cards.delete(name); }
    }
  }

  let trends = null;
  function trendFor(name) {
    const tr = trends && trends.hosts[name];
    if (!tr) return { load: trends && trends.load && trends.load.hosts[name] };
    const series = (key) => tr.t.map((t, i) => ({ t, v: tr[key][i] })).filter((p) => p.v != null);
    return {
      cpu: series('cpu'), mem: series('mem'), disk: series('disk_util'), storage: series('storage'), temp: series('temp'),
      load: trends.load && trends.load.hosts[name],
    };
  }

  // -- load of every server, in one graph --------------------------------------------
  // The chips pick what this view shows; "Show these by default" saves the choice on the
  // server, so it's what every browser starts with (new servers start shown).
  const fleet = { hours: loadPref('fleetHours', 24), data: null, shown: new Set(), saved: new Set(), known: new Set() };
  const sameSet = (a, b) => a.size === b.size && [...a].every((x) => b.has(x));
  async function loadFleet() {
    const data = await api(`/api/fleet-load?hours=${fleet.hours}`);
    if (!document.body.contains(grid)) return;
    fleet.data = data;
    fleet.saved = new Set(data.default);
    for (const n of data.names) {
      if (!fleet.known.has(n) && fleet.saved.has(n)) fleet.shown.add(n); // first sight: the saved default
      fleet.known.add(n);
    }
    for (const n of [...fleet.shown]) if (!data.names.includes(n)) fleet.shown.delete(n);
    drawFleet();
  }
  function drawFleet() {
    const data = fleet.data;
    if (!data || !document.body.contains(grid)) return;
    $('#fleet-card').hidden = !data.names.length;
    document.querySelectorAll('#fleet-range button').forEach((b) => b.setAttribute('aria-checked', String(+b.dataset.hours === fleet.hours)));
    $('#fleet-chips').replaceChildren(...data.names.map((n, i) => h('button', {
      class: `fleet-chip c${(i % 8) + 1}`, type: 'button', 'aria-pressed': String(fleet.shown.has(n)),
      onclick: () => { if (fleet.shown.has(n)) fleet.shown.delete(n); else fleet.shown.add(n); drawFleet(); },
    }, h('span', { class: 'key' }), n)));
    const x1 = serverNow();
    const series = data.names.map((n, i) => ({ n, slot: (i % 8) + 1 })).filter((s) => fleet.shown.has(s.n)).map((s) => {
      const hs = data.hosts[s.n];
      return { label: s.n, slot: s.slot, points: hs ? hs.t.map((t, k) => ({ t, v: hs.load[k] })) : [] };
    });
    lineChart($('#chart-fleet'), {
      title: 'Load of every server', series, x0: x1 - data.hours * 3600, x1, yMax: 100, fmt: fmtPct,
      minGap: data.bucket * 3, empty: 'No servers selected',
      tipTime: (t) => fmtClock(t, data.hours > 24),
    });
    const changed = !sameSet(fleet.shown, fleet.saved);
    $('#fleet-save').hidden = !changed;
    $('#fleet-note').textContent = changed ? 'Not what new visitors see yet.'
      : `Overall load: CPU, memory and disk I/O combined, averaged per ${fmtDuration(data.bucket)}.`;
  }
  $('#fleet-save').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      await apiPost('/api/fleet-graph', { hosts: [...fleet.shown] });
      fleet.saved = new Set(fleet.shown);
      drawFleet();
      $('#fleet-note').textContent = 'Saved: these servers show in the graph by default.';
    } catch (err) {
      $('#fleet-note').textContent = `Couldn't save that: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });
  document.querySelectorAll('#fleet-range button').forEach((b) => b.addEventListener('click', () => {
    fleet.hours = +b.dataset.hours;
    savePref('fleetHours', fleet.hours);
    loadFleet().catch(() => {});
  }));
  window.addEventListener('resize', () => drawFleet());

  every(5000, async () => { await refreshHosts(); draw(); });
  every(30000, async () => { trends = await api('/api/trends'); draw(); });
  every(60000, loadFleet);
}

function updateCard(card, host, trend = {}) {
  card.href = '#/host/' + encodeURIComponent(host.name);
  card.classList.toggle('is-offline', host.status !== 'online');
  $('.host-name', card).textContent = host.name;
  setStatus($('.status', card), host.status);
  // Something abnormal and not muted: a small warning badge beside the name.
  let warn = $('.abn-flag', card);
  if (host.abnormal_attention && !warn) {
    warn = h('span', { class: 'abn-flag' });
    $('.host-name', card).after(warn);
  }
  if (warn) {
    warn.hidden = !host.abnormal_attention;
    warn.textContent = `⚠ ${host.abnormal_attention || ''}`;
    warn.title = `${host.abnormal_attention} abnormal thing${host.abnormal_attention === 1 ? '' : 's'}; open the host to see them`;
  }
  $('.host-sub', card).textContent = subline(host);

  const meters = [];
  if (host.cpu) {
    const disk = fullestDisk(host);
    const mem = host.memory || {};
    const hot = hottest(host.temps);
    const keyed = (part, m) => { m.dataset.part = part; return m; };
    meters.push(
      h('div', { class: 'load-block' },
        loadMeter(trend.load && trend.load.load != null ? trend.load : null, 'avg'),
        loadMeter(trend.load && trend.load.high1, 'high')),
      keyed('cpu', meter('CPU', host.cpu.percent, `${host.cpu.count} cores`, trend.cpu || [])),
      keyed('mem', meter('Memory', mem.percent, `${fmtBytes(mem.used)} of ${fmtBytes(mem.total)} used`, trend.mem || [])),
      keyed('disk_util', meter('Disk I/O', host.disk_io ? host.disk_io.util : null,
        host.disk_io ? `Busiest disk. Read ${fmtRate(host.disk_io.read_rate)}, write ${fmtRate(host.disk_io.write_rate)}` : 'Not reported',
        trend.disk || [])),
      keyed('storage', meter('Storage', disk ? disk.percent : null,
        disk ? `Fullest filesystem: ${disk.mount} (${fmtBytes(disk.used)} of ${fmtBytes(disk.total)})` : 'No filesystems',
        trend.storage || [])),
      // Not part of the load: its own row, only for hosts that have sensors. The bar and
      // sparkline use a fixed 0-100 °C (32-212 °F) scale, so hosts compare like the percentages do.
      ...(hot ? [keyed('temp', meter('Temp', hot.temp,
        `Hottest ${hot.kind === 'cpu' ? 'CPU ' : ''}sensor: ${hot.name}`, trend.temp || [], fmtTemp(hot.temp),
        { fmt: fmtTemp, level: { full: 'critical', warning: 'warning' }[tempLevel(hot)] }))] : []),
    );
  }
  $('.meters', card).replaceChildren(...meters);

  const foot = $('.card-foot', card);
  const age = host.last_seen ? host.server_time - host.last_seen : null;
  const item = (label, value) => h('span', null, label + ' ', h('b', { text: value }));
  const phone = host.phone || {};
  foot.replaceChildren(...[
    // A phone's card leads with what you'd check first on a phone.
    phone.battery && item('Battery', fmtBattery(phone.battery) + (isCharging(phone.battery) ? ' ⚡' : '')),
    phone.cellular && item('Signal', fmtSignal(phone.cellular)),
    phone.fix && item('GPS fix', fmtAgo(serverNow() - phone.fix.t)),
    host.uptime != null && item('Up', fmtDuration(host.uptime)),
    item(host.status === 'online' ? 'Updated' : 'Last seen', fmtAgo(age)),
  ].filter(Boolean));

  const err = $('.card-error', card);
  err.hidden = !host.error;
  err.textContent = host.error || '';
}

// -- host detail -------------------------------------------------------------

function renderDetail(name) {
  document.title = `${name} · ServerStats`;
  const app = $('#app');
  app.replaceChildren($('#tpl-detail').content.cloneNode(true));
  $('#d-name').textContent = name;
  const enc = encodeURIComponent(name);
  const proc = state.proc;
  proc.limit = 50;
  let host = null;
  let procData = [];
  let history = null;

  // range selector
  const rangeBtns = [...document.querySelectorAll('#range button')];
  // A dragged-out time window on the charts; null = the range buttons' "last N".
  let zoom = null;
  const markRange = () => rangeBtns.forEach((b) => {
    b.setAttribute('aria-checked', String(!zoom && Number(b.dataset.hours) === state.range));
  });
  function zoomTo(a, b) {
    let [t0, t1] = a < b ? [a, b] : [b, a];
    if (t1 - t0 < 60) { const mid = (t0 + t1) / 2; t0 = mid - 30; t1 = mid + 30; } // at least a minute
    t1 = Math.min(t1, serverNow());
    zoom = { x0: t0, x1: t1 };
    const sameDay = new Date(t0 * 1000).toDateString() === new Date(t1 * 1000).toDateString();
    $('#zoom-text').textContent = `${fmtWhen(t0)} – ${sameDay ? fmtClock(t1, false) : fmtWhen(t1)}`;
    $('#zoom-bar').hidden = false;
    markRange();
    loadHistory(true);
  }
  function resetZoom() {
    if (!zoom) return;
    zoom = null;
    $('#zoom-bar').hidden = true;
    markRange();
    loadHistory(true);
  }
  $('#zoom-reset').addEventListener('click', resetZoom);
  markRange();
  rangeBtns.forEach((b) => b.addEventListener('click', () => {
    zoom = null;
    $('#zoom-bar').hidden = true;
    state.range = Number(b.dataset.hours);
    savePref('range', state.range);
    markRange();
    loadHistory(true);
  }));

  // process table controls
  const filter = $('#proc-filter');
  filter.value = proc.filter;
  filter.addEventListener('input', () => { proc.filter = filter.value; proc.limit = 50; drawProcs(); });
  const pause = $('#proc-pause');
  pause.checked = proc.paused;
  pause.addEventListener('change', () => { proc.paused = pause.checked; if (!proc.paused && host) { procData = host.processes; drawProcs(); } });
  document.querySelectorAll('#proc-table th[data-sort]').forEach((th) => {
    th.tabIndex = 0;
    const sort = () => {
      const key = th.dataset.sort;
      if (proc.sortKey === key) proc.sortDir *= -1;
      else { proc.sortKey = key; proc.sortDir = ['user', 'name', 'state'].includes(key) ? 1 : -1; }
      drawProcs();
    };
    th.addEventListener('click', sort);
    th.addEventListener('keydown', (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); sort(); } });
  });
  $('#proc-more').addEventListener('click', () => { proc.limit = Infinity; drawProcs(); });

  let first = true;
  async function loadHost() {
    const before = Date.now() / 1000;
    try {
      host = await api(`/api/hosts/${enc}`);
    } catch (e) {
      if (e.status === 404) {
        clearTimers();
        app.replaceChildren(h('div', { class: 'empty' },
          h('h2', { text: 'Unknown host' }),
          h('p', null, h('a', { href: '#/' , text: 'Back to all hosts' }))));
      }
      throw e;
    }
    state.skew = host.server_time - before;
    loadAbn();
    // Only now do we know whether this is a phone, and the track and the
    // battery/signal history are fetched only for phones: kick them once.
    if (first) {
      first = false;
      if (isPhone(host)) { loadTrack(); loadHistory(true); }
    }
    if (frozen) return; // viewing history: keep the page still (see freeze)
    drawLive();
  }

  function drawLive() {
    if (!host) return;
    if (!proc.paused) procData = host.processes || [];
    drawHost();
    drawTemps();
    drawGpu();
    drawClock();
    drawPhone();
    drawDocker();
    drawProcs();
  }

  // While a past moment is open (a chart point or a picked load peak), the
  // live parts of the page (tiles, Docker, processes, charts) hold still, so
  // what's on screen doesn't shift while you compare. Data keeps loading in
  // the background and shows as soon as you go back to live.
  let frozen = null; // label of the time being viewed
  function freeze(t) {
    frozen = fmtWhen(t);
    $('#d-paused-text').textContent = `Live updates paused while you look at ${frozen}.`;
    $('#d-paused').hidden = false;
    $('#proc-paused').hidden = false;
  }
  function unfreeze() {
    if (!frozen) return;
    frozen = null;
    $('#d-paused').hidden = true;
    $('#proc-paused').hidden = true;
    drawLive();
    drawCharts();
    drawPeaks();
  }
  $('#d-resume').addEventListener('click', () => {
    if (chartPick) closeMoment();
    pickUser = false; // the Load peaks panel may follow the busiest time again
    unfreeze();
  });

  let historySeq = 0;
  let historyAt = 0;
  let phoneHistory = null;
  async function loadHistory(force) {
    // A zoomed-in window is in the past and doesn't change.
    if (!force && zoom) return;
    // Long ranges are hourly averages; refetching them every 30s buys nothing.
    if (!force && state.range > 24 && Date.now() - historyAt < 300000) return;
    const seq = ++historySeq;
    const charts = document.querySelectorAll('.chart');
    charts.forEach((c) => c.classList.add('loading'));
    const window = zoom ? `start=${zoom.x0}&end=${zoom.x1}` : `hours=${state.range}`;
    try {
      // Battery and signal live in their own tables (they're never rolled up),
      // so they come from their own endpoint, over the same window.
      const [data, phone] = await Promise.all([
        api(`/api/hosts/${enc}/history?${window}`),
        isPhone(host) ? api(`/api/hosts/${enc}/phone-history?${window}`) : null,
      ]);
      if (seq !== historySeq) return; // a newer range was picked meanwhile
      history = data;
      phoneHistory = phone;
      historyAt = Date.now();
      if (!frozen || force) drawCharts();
    } finally {
      if (seq === historySeq) charts.forEach((c) => c.classList.remove('loading'));
    }
  }

  const updateBtn = $('#d-update-btn');
  updateBtn.addEventListener('click', async () => {
    const version = state.meta ? state.meta.agent_version : 'the latest version';
    if (!confirm(`Update ${name}'s agent to ${version}? It will download and run the agent code this server provides.`)) return;
    updateBtn.disabled = true;
    try {
      await apiPost(`/api/hosts/${enc}/update`);
      await loadHost();
    } catch (e) {
      $('#d-update-text').textContent = `Couldn't request the update: ${e.message}`;
    } finally {
      updateBtn.disabled = false;
    }
  });

  function drawUpdate() {
    const row = $('#d-update');
    const latest = state.meta && state.meta.agent_version;
    let text = '', button = '';
    if (host.mode === 'agent' && host.agent_version) {
      if (host.update_failed && host.update_failed === latest) text = `The update to ${latest} failed to start on this host, so it's running ${host.agent_version}. Check its log, then rerun the installer to retry.`;
      else if (host.update_pending) text = `Update to ${latest} requested; the agent picks it up on its next report.`;
      else if (host.update_failed) text = `The update to ${host.update_failed} failed to start on this host, so it's running ${host.agent_version}. Check its log.`;
      else if (host.update_available && host.updates) { text = `Agent ${host.agent_version} · ${latest} is available.`; button = `Update agent to ${latest}`; }
      else if (host.update_available) text = `Agent ${host.agent_version} · ${latest} is available. This agent doesn't accept remote updates; rerun the installer on the host.`;
    }
    row.hidden = !text;
    $('#d-update-text').textContent = text;
    updateBtn.hidden = !button;
    updateBtn.textContent = button;
  }

  const removeBtn = $('#d-remove');
  removeBtn.addEventListener('click', async () => {
    if (!confirm(`Remove ${name} and all of its history? If its agent is still running it can't report any more; `
      + 'uninstall it on the host (install.sh --uninstall) or join again.')) return;
    try {
      await apiPost(`/api/hosts/${enc}/remove`);
      location.hash = '#/';
    } catch (e) {
      alert(`Couldn't remove ${name}: ${e.message}`);
    }
  });

  const renameBtn = $('#d-rename');
  renameBtn.addEventListener('click', async () => {
    const input = prompt(`New name for ${name}? Its history and token stay with it. `
      + "The agent's own --name setting isn't changed; it only affects the first join.", name);
    const next = input === null ? '' : input.trim();
    if (!next || next === name) return;
    try {
      const r = await apiPost(`/api/hosts/${enc}/rename`, { name: next });
      location.hash = '#/host/' + encodeURIComponent(r.name);
    } catch (e) {
      alert(`Couldn't rename ${name}: ${e.message}`);
    }
  });

  function drawHost() {
    markRange();
    drawUpdate();
    removeBtn.hidden = !host.enrolled;
    renameBtn.hidden = !host.enrolled;
    setStatus($('#d-status'), host.status);
    const sub = [
      host.description,
      host.os,
      host.kernel && `kernel ${host.kernel}`,
      host.arch,
      host.hostname && host.hostname !== host.name && `hostname ${host.hostname}`,
      isPhone(host) && (host.android || {}).device,
      isPhone(host) && (host.android || {}).api && `Android API ${host.android.api}`,
      host.mode === 'ssh' ? `SSH ${host.target}` : `agent ${host.agent_version || ''}`.trim(),
      host.host_key,
    ].filter(Boolean);
    $('#d-sub').textContent = sub.join(' · ');

    const banner = $('#d-error');
    const age = host.last_seen ? host.server_time - host.last_seen : null;
    let msg = host.error || '';
    if (!msg && host.status === 'offline') msg = `No report for ${fmtAgo(age).replace(' ago', '')}. Showing the last data received.`;
    if (!msg && host.status === 'pending') msg = host.mode === 'agent'
      ? 'Waiting for the agent to send its first report.'
      : 'Connecting over SSH…';
    banner.hidden = !msg;
    banner.textContent = msg;

    const tiles = $('#d-tiles');
    if (!host.cpu) { tiles.replaceChildren(); return; }
    const mem = host.memory || {};
    const dio = host.disk_io || {};
    const disk = fullestDisk(host);
    const net = host.net || {};
    const tasks = host.tasks || {};
    const hot = hottest(host.temps);
    const phone = host.phone || {};
    const battery = phone.battery || host.battery;
    const cell = phone.cellular || host.cellular;
    // A phone reports no overall CPU % and no load average: Android blocks the
    // files they come from. Those tiles say so rather than reading 0%.
    const cpuSub = host.load ? `${host.cpu.count} cores · load ${host.load.map((l) => l.toFixed(2)).join(' ')}`
      : host.cpu.online != null && host.cpu.online !== host.cpu.count
        ? `${host.cpu.online} of ${host.cpu.count} cores online` : `${host.cpu.count} cores`;
    tiles.replaceChildren(
      host.cpu.percent == null
        ? tile('CPU', '—', `${cpuSub} · not available on this host`)
        : tile('CPU', fmtPct(host.cpu.percent), cpuSub),
      ...(host.cpu.visible_percent != null
        ? [tile('CPU · agent', fmtPct(host.cpu.visible_percent), 'the processes the agent can see')] : []),
      tile('Memory', fmtPct(mem.percent),
        `${fmtBytes(mem.used)} of ${fmtBytes(mem.total)}` + (mem.swap_total ? ` · swap ${fmtBytes(mem.swap_used)}` : '')),
      ...(battery ? [tile('Battery', fmtBattery(battery),
        [isCharging(battery) ? '⚡ charging' : (battery.status || '').toLowerCase().replace(/_/g, ' ') || null,
          battery.temp != null ? fmtTemp(battery.temp) : null].filter(Boolean).join(' · '))] : []),
      ...(cell ? [tile('Signal', fmtSignal(cell),
        [cell.type ? cell.type.toUpperCase() : null, cell.operator || null, signalWords(cell.dbm)]
          .filter(Boolean).join(' · '))] : []),
      ...(phone.fix ? [tile('Last GPS fix', fmtAgo(serverNow() - phone.fix.t),
        `${fmtLatLon(phone.fix.lat, phone.fix.lon)} · ±${fmtMetres(phone.fix.accuracy)}`)] : []),
      ...(dio.util == null
        ? [] : [tile('Disk I/O busy', fmtPct(dio.util), `read ${fmtRate(dio.read_rate)} · write ${fmtRate(dio.write_rate)}`)]),
      tile('Storage (fullest)', disk ? fmtPct(disk.percent) : '—',
        disk ? `${disk.mount} · ${fmtBytes(disk.free ?? disk.total - disk.used)} free` : 'no filesystems'),
      ...(hot ? [tile('Temperature', fmtTemp(hot.temp), hot.name)] : []),
      tile('Network in', fmtRate(net.rx_rate), `out ${fmtRate(net.tx_rate)}`),
      tile('Tasks', fmtNum(tasks.total),
        `${fmtNum(tasks.running)} running · ${fmtNum(tasks.threads)} threads`
        + (tasks.zombie ? ` · ${tasks.zombie} zombie` : '') + (isPhone(host) ? ' · Termux only' : '')),
      tile('Uptime', fmtDuration(host.uptime), `updated ${fmtAgo(age)}`),
    );

    // storage table
    const disks = (host.disks || []).slice().sort((a, b) => a.mount.localeCompare(b.mount));
    $('#storage-table tbody').replaceChildren(...(disks.length ? disks.map((d) => h('tr', null,
      h('td', { text: d.mount }),
      h('td', { class: 'muted', text: d.device }),
      h('td', { class: 'muted', text: d.fs }),
      h('td', { class: 'num', text: fmtBytes(d.used) }),
      h('td', { class: 'num', text: fmtBytes(d.free ?? d.total - d.used) }),
      h('td', { class: 'num', text: fmtBytes(d.total) }),
      h('td', null, meter(null, d.percent, `${d.mount}: ${fmtPct(d.percent)} used`)),
    )) : [h('tr', null, h('td', { colspan: 7, class: 'muted', text: 'No local filesystems reported' }))]));

    // disk activity table
    const devs = dio.devices || [];
    $('#diskio-table tbody').replaceChildren(...(devs.length ? devs.map((d) => h('tr', null,
      h('td', null, d.label, d.label !== d.name ? h('span', { class: 'muted', text: ` (${d.name})` }) : null),
      h('td', { class: 'num', text: fmtRate(d.read_rate) }),
      h('td', { class: 'num', text: fmtRate(d.write_rate) }),
      h('td', null, meter(null, d.util, `${d.label}: ${fmtPct(d.util)} busy`)),
    )) : [h('tr', null, h('td', { colspan: 4, class: 'muted', text: 'No disk activity reported' }))]));
  }

  // Stacks the user has expanded to show their containers.
  const expanded = new Set();

  const TEMP_KINDS = { cpu: 'CPU', gpu: 'GPU', disk: 'Drives', board: 'Board', battery: 'Battery', other: 'Other' };

  function drawTemps() {
    const temps = host.temps || [];
    $('#temp-card').hidden = !temps.length;
    if (!temps.length) return;
    $('#temp-count').textContent = temps.length > 1 ? `${temps.length} sensors` : '';
    const order = Object.keys(TEMP_KINDS);
    const sorted = temps.slice().sort((a, b) => order.indexOf(a.kind) - order.indexOf(b.kind) || a.name.localeCompare(b.name));
    $('#temp-table tbody').replaceChildren(...sorted.map((t) => {
      const level = tempLevel(t);
      const limits = [t.high != null ? fmtTemp(t.high) : null, t.crit != null ? fmtTemp(t.crit) : null].filter(Boolean);
      return h('tr', null,
        h('td', null, h('b', { text: t.name }), h('small', { class: 'muted', text: ` ${TEMP_KINDS[t.kind]}` })),
        h('td', { class: 'muted', text: t.chip || '—' }),
        h('td', { class: 'num' }, h('span', { class: 'meter-value' + (level ? ` is-${level}` : ''), text: fmtTemp(t.temp) })),
        h('td', { class: 'num muted', text: limits.length ? limits.join(' / ') : '—' }));
    }));
  }

  function drawGpu() {
    const gp = host.gpu;
    const ctl = host.gpu_ctl; // only Windows agents send this
    $('#gpu-card').hidden = !gp && !(ctl && ctl.present);
    if ($('#gpu-card').hidden) return;

    const on = ctl ? ctl.enabled : !!gp;
    const want = host.gpu_pref != null ? host.gpu_pref : on;
    const toggle = $('#gpu-toggle');
    toggle.hidden = !(host.mode === 'agent' && ctl);
    toggle.textContent = want ? 'Turn off GPU stats' : 'Turn on GPU stats';
    toggle.dataset.want = String(!want);
    let stateText = '';
    if (want !== on) {
      stateText = `Turning GPU stats ${want ? 'on' : 'off'}; the agent picks this up on its next report.`;
    } else if (!on) {
      stateText = 'GPU stats are off for this host. Turn them on to see how busy each GPU is and how much of its memory is in use.';
    }
    $('#gpu-state').hidden = !stateText;
    $('#gpu-state').textContent = stateText;

    const err = $('#gpu-error');
    err.hidden = !(gp && gp.error);
    err.textContent = (gp && gp.error) || '';
    const showData = !!(gp && !gp.error);
    $('#gpu-body').hidden = !showData;
    $('#gpu-count').textContent = showData && gp.adapters.length > 1 ? `${gp.adapters.length} GPUs` : '';
    if (!showData) return;
    $('#gpu-table tbody').replaceChildren(...(gp.adapters.length ? gp.adapters.map((a) => {
      const memPct = a.mem_total ? (100 * a.mem_used) / a.mem_total : null;
      return h('tr', null,
        h('td', null, h('b', { text: a.name })),
        h('td', null, meter(null, a.util, `${fmtPct(a.util)} busy` + (a.engine ? ` · mostly ${a.engine}` : ''),
          null, a.engine ? `${fmtPct(a.util)} · ${a.engine}` : fmtPct(a.util))),
        h('td', { class: 'mem-cell' }, a.mem_total
          ? meter(null, memPct, `${fmtBytes(a.mem_used)} of ${fmtBytes(a.mem_total)}`, null, `${fmtBytes(a.mem_used)} · ${fmtPct(memPct)}`)
          : h('span', { text: fmtBytes(a.mem_used) })),
        h('td', { class: 'num', text: fmtTemp(a.temp) }),
        h('td', { class: 'num', text: a.shared_used == null ? '—' : fmtBytes(a.shared_used) }));
    }) : [h('tr', null, h('td', { colspan: 5, class: 'muted', text: 'No GPU data yet' }))]));
  }

  // -- phones: the CPU clock proxy, and where the phone is -------------------

  function drawClock() {
    const clock = host.cpu_clock;
    // Hidden unless the clock actually moves: on some phones the governor pins
    // every core at its maximum, and a constant 100% reads as a meaning it hasn't.
    const show = !!(clock && clock.cores && clock.cores.length && clock.moving);
    $('#clock-card').hidden = !show;
    if (!show) return;
    $('#clock-count').textContent = `${clock.cores.length} cores`;
    // cpufreq reports kHz; show MHz below a gigahertz, where phones spend
    // most of their time.
    const ghz = (khz) => (khz >= 1e6 ? `${(khz / 1e6).toFixed(2)} GHz` : `${Math.round(khz / 1e3)} MHz`);
    $('#clock-table tbody').replaceChildren(...clock.cores.map((c) => h('tr', null,
      h('td', null, h('b', { text: `Core ${c.id}` })),
      h('td', { class: 'num', text: ghz(c.cur) }),
      h('td', { class: 'num muted', text: ghz(c.max) }),
      h('td', null, meter(null, c.percent, `Core ${c.id}: ${ghz(c.cur)} of ${ghz(c.max)}`)))));
  }

  // The track range is its own thing: GPS comes every few seconds, so the
  // ranges that suit the history charts are the wrong ones for a map.
  let trackHours = loadPref('trackHours', 3);
  let track = null;
  let trackSeq = 0;
  resetMapView();   // a fresh host starts fitted to its track
  const gpsRangeBtns = [...document.querySelectorAll('#gps-range button')];
  const markTrackRange = () => gpsRangeBtns.forEach((b) => {
    b.setAttribute('aria-checked', String(Number(b.dataset.hours) === trackHours));
  });
  gpsRangeBtns.forEach((b) => b.addEventListener('click', () => {
    trackHours = Number(b.dataset.hours);
    savePref('trackHours', trackHours);
    markTrackRange();
    resetMapView();   // a different span of track wants a different view
    loadTrack();
  }));
  markTrackRange();

  // Which backdrop the track is drawn on. The track is already loaded whichever
  // is picked, so this only redraws: no fetch, and with "Plain" nothing at all
  // is asked of a tile host. Only the configured layers get a button.
  const markTrackView = () => {
    const layers = tileLayers();
    const seg = $('#gps-view');
    seg.hidden = !layers.length;
    if (seg.hidden) return;
    const want = (currentLayer() || {}).id || 'plain';
    seg.replaceChildren(...[...layers, { id: 'plain', label: 'Plain', hint: 'Plain grid, no tiles' }]
      .map((l) => {
        const b = h('button', { type: 'button', text: l.label });
        b.setAttribute('role', 'radio');
        b.setAttribute('aria-label', l.hint);
        b.setAttribute('aria-checked', String(l.id === want));
        b.addEventListener('click', () => {
          mapView = l.id;
          savePref('mapView', mapView);
          markTrackView();
          drawPhone();
        });
        return b;
      }));
  };
  markTrackView();

  async function loadTrack() {
    if (!isPhone(host)) return;
    const seq = ++trackSeq;
    const map = $('#gps-map');
    map.classList.add('loading');
    try {
      const data = await api(`/api/hosts/${enc}/track?hours=${trackHours}`);
      if (seq !== trackSeq) return;
      track = data;
      drawPhone();
    } finally {
      if (seq === trackSeq) map.classList.remove('loading');
    }
  }

  function drawPhone() {
    const card = $('#android-card');
    card.hidden = !isPhone(host);
    if (card.hidden) return;
    markTrackRange();
    markTrackView();
    const phone = host.phone || {};
    const loc = host.location || {};
    const fix = phone.fix;
    const now = serverNow();

    // Downloads: the same range as the map, as a file a mapping tool or a
    // spreadsheet can open.
    const range = `?hours=${trackHours}`;
    $('#gps-gpx').href = `/api/hosts/${enc}/track.gpx${range}`;
    $('#gps-csv').href = `/api/hosts/${enc}/track.csv${range}`;

    let state = '';
    if (!(host.android || {}).api && !fix && !track) state = 'Waiting for the first GPS fix.';
    else if (loc.throttled) {
      state = 'Fixes are arriving about 10 minutes apart: Android is throttling the app\'s location in the '
        + 'background. Put com.termux.api in location_background_throttle_package_whitelist over adb '
        + '(install-termux.sh prints the command), then restart the agent.';
    } else if (((host.android || {}).missing || []).includes('location')) {
      state = 'This host reports no location: Termux:API or termux-location is missing, or GPS was turned off '
        + 'at install time (--no-gps).';
    } else if (loc.error && !fix) {
      state = `No position yet: ${loc.error}`;
    }
    $('#gps-state').hidden = !state;
    $('#gps-state').textContent = state;

    $('#gps-tiles').replaceChildren(
      tile('Last fix', fix ? fmtAgo(now - fix.t) : '—',
        fix ? fmtLatLon(fix.lat, fix.lon) : 'nothing recorded yet'),
      tile('Accuracy', fix ? `±${fmtMetres(fix.accuracy)}` : '—',
        fix && fix.accuracy != null ? 'where the phone could be' : 'not reported'),
      ...(track && track.total ? [
        tile('Fixes', fmtNum(track.total), `in ${fmtSpan(trackHours)}`),
        tile('Distance', fmtMetres(trackLength(track)), 'along the track shown'),
      ] : []),
    );

    trackMap($('#gps-map'), { track, host: host.name,
      empty: track ? `No GPS fixes in the last ${fmtSpan(trackHours)}.` : 'Loading the track…' });

    const notes = [];
    if (track && track.stride > 1) {
      notes.push(`Showing every ${track.stride}th of ${fmtNum(track.total)} fixes; the downloads and the stored `
        + 'track have all of them.');
    } else if (track && track.total) {
      notes.push(`All ${fmtNum(track.total)} fixes in this range.`);
    }
    if (loc.dropped) notes.push(`${fmtNum(loc.dropped)} fix(es) were dropped before they could be sent.`);
    // Worth saying plainly: with tiles on, opening this page asks the tile host
    // for the squares around the phone, so it learns roughly where it is.
    const layer = currentLayer();
    notes.push(layer
      ? `${layer.label} tiles come from the server configured in settings.${layer.url}, so opening this `
        + 'page tells that tile host roughly where the phone is; Plain draws the track on a grid instead '
        + 'and asks it for nothing.'
      : (tilesConfigured()
        ? 'Drawn on a plain grid in metres: nothing is fetched from outside this server. '
          + `${tileLayers().map((l) => l.label).join(' and ')} fetch tiles, which tells that tile host `
          + 'roughly where the phone is.'
        : 'Drawn without map tiles, so nothing is fetched from outside this server: the grid and scale bar '
          + 'are in metres.'));
    notes.push('Download the range as GPX for a mapping tool, or CSV for a spreadsheet.');
    $('#gps-note').textContent = notes.join(' ');
  }

  function drawDocker() {
    const dk = host.docker;
    const ctl = host.docker_ctl; // null for SSH hosts and agents older than 1.4.0
    $('#docker-card').hidden = !dk && !(ctl && ctl.present);
    if ($('#docker-card').hidden) return;

    // On/off from the dashboard (agent hosts whose agent can read Docker).
    const on = ctl ? ctl.enabled : !!dk;
    const want = host.docker_pref != null ? host.docker_pref : on;
    const toggle = $('#docker-toggle');
    toggle.hidden = !(host.mode === 'agent' && ctl && ctl.available);
    toggle.textContent = want ? 'Turn off Docker stats' : 'Turn on Docker stats';
    toggle.dataset.want = String(!want);
    let stateText = '';
    if (host.mode === 'agent' && ctl && !ctl.available) {
      stateText = "Docker is running on this host, but the agent can't read it yet. Rerun the installer on this host once "
        + '(it sets up read-only access to Docker), then turn Docker stats on here.';
    } else if (want !== on) {
      stateText = want ? 'Turning Docker stats on; the agent picks this up on its next report.'
        : 'Turning Docker stats off; the agent picks this up on its next report.';
    } else if (!on) {
      stateText = "Docker stats are off for this host. Turn them on to see each compose stack's share of CPU, memory, "
        + 'disk and network. The agent reads Docker through a read-only helper; it never gets Docker access itself.';
    }
    $('#docker-state').hidden = !stateText;
    $('#docker-state').textContent = stateText;

    const err = $('#docker-error');
    err.hidden = !(dk && dk.error);
    err.textContent = (dk && dk.error) || '';
    const showData = !!(dk && !dk.error);
    $('#docker-body').hidden = !showData;
    if (!showData) {
      $('#docker-count').textContent = '';
      $('#docker-summary').textContent = '';
      $('#docker-note').textContent = '';
      return;
    }
    const containers = dk.containers || [];
    const ncpu = (host.cpu && host.cpu.count) || 1;

    // Group containers by compose project; standalone containers stand alone.
    const groups = new Map();
    const group = (key, name, kind) => {
      if (!groups.has(key)) groups.set(key, { key, name, kind, containers: [], volumeBytes: 0, volumes: 0 });
      return groups.get(key);
    };
    for (const c of containers) {
      if (c.project) group('p:' + c.project, c.project, 'stack').containers.push(c);
      else group('c:' + c.name, c.name, 'container').containers.push(c);
    }
    const diskKnown = Array.isArray(dk.volumes);
    for (const v of dk.volumes || []) {
      const g = v.project ? group('p:' + v.project, v.project, 'stack')
        : v.container ? group('c:' + v.container, v.container, 'container')
          : group('unused', 'Unused volumes', 'volumes');
      g.volumeBytes += v.size || 0;
      g.volumes += 1;
    }

    const total = (list, key) => {
      const vals = list.map((c) => c[key]).filter((v) => v != null);
      return vals.length ? vals.reduce((a, b) => a + b, 0) : null;
    };
    const pair = (a, b, fmt) => (a == null && b == null ? '—' : `${fmt(a)} / ${fmt(b)}`);
    const cells = (list, extraDisk) => {
      const cpu = total(list, 'cpu'), mem = total(list, 'mem'), memPct = total(list, 'mem_percent');
      const rw = total(list, 'disk');
      const disk = diskKnown ? (rw || 0) + extraDisk : null;
      return [
        h('td', null, meter(null, cpu == null ? null : cpu / ncpu,
          cpu == null ? 'Not measured' : `${fmtPct(cpu)} of one core (${ncpu} cores)`)),
        h('td', { class: 'mem-cell' }, meter(null, memPct, mem == null ? 'Not measured' : `${fmtBytes(mem)} of ${fmtBytes(host.memory.total)}`,
          null, mem == null ? '—' : `${fmtBytes(mem)} · ${fmtPct(memPct)}`)),
        h('td', { class: 'num', text: pair(total(list, 'read_rate'), total(list, 'write_rate'), fmtRate) }),
        h('td', { class: 'num', text: pair(total(list, 'rx_rate'), total(list, 'tx_rate'), fmtRate) }),
        h('td', { class: 'num', text: disk == null ? '—' : fmtBytes(disk) }),
      ];
    };

    const order = { stack: 0, container: 1, volumes: 2 };
    const rows = [];
    for (const g of [...groups.values()].sort((a, b) => order[a.kind] - order[b.kind] || a.name.localeCompare(b.name))) {
      const open = expanded.has(g.key);
      const canExpand = g.kind === 'stack' && g.containers.length > 0;
      const nameCell = h('td', { class: 'stack-name' },
        canExpand ? h('button', {
          class: 'expander', type: 'button', 'aria-expanded': String(open),
          'aria-label': `${open ? 'Hide' : 'Show'} containers in ${g.name}`,
          onclick: () => { if (open) expanded.delete(g.key); else expanded.add(g.key); drawDocker(); },
        }, open ? '▾' : '▸') : h('span', { class: 'expander-spacer' }),
        h('b', { text: g.name }),
        g.kind === 'container' && h('span', { class: 'muted', text: ' standalone' }),
        g.volumes ? h('span', { class: 'muted', text: ` · ${g.volumes} volume${g.volumes > 1 ? 's' : ''}` }) : null);
      if (g.kind === 'volumes') {
        rows.push(h('tr', { class: 'stack-row' }, nameCell, h('td', { class: 'num', text: '—' }),
          h('td'), h('td'), h('td'), h('td'), h('td', { class: 'num', text: fmtBytes(g.volumeBytes) })));
        continue;
      }
      rows.push(h('tr', { class: 'stack-row' }, nameCell,
        h('td', { class: 'num', text: g.containers.length }), ...cells(g.containers, g.volumeBytes)));
      if (open) {
        for (const c of g.containers) {
          rows.push(h('tr', { class: 'container-row' },
            h('td', { class: 'stack-name', title: `${c.image} · ${c.status}` },
              h('span', { class: 'expander-spacer' }), c.service || c.name,
              h('span', { class: 'muted', text: ` ${c.image}` })),
            h('td', { class: 'num muted', text: c.status.split(' ')[0] }),
            ...cells([c], 0)));
        }
      }
    }
    $('#docker-table tbody').replaceChildren(...(rows.length ? rows
      : [h('tr', null, h('td', { colspan: 7, class: 'muted', text: 'No running containers' }))]));

    const stacks = [...groups.values()].filter((g) => g.kind === 'stack').length;
    $('#docker-count').textContent = containers.length
      ? `${containers.length} running container${containers.length > 1 ? 's' : ''} · ${stacks} stack${stacks === 1 ? '' : 's'}` : '';
    const cpu = total(containers, 'cpu'), memPct = total(containers, 'mem_percent');
    $('#docker-summary').textContent = containers.length && cpu != null
      ? `Containers are using ${fmtPct(cpu / ncpu)} of this host's CPU and ${fmtPct(memPct)} of its memory.` : '';
    $('#docker-note').textContent = dk.error ? '' : diskKnown
      ? `Disk space is container writable layers plus their volumes (bind mounts not included), measured ${fmtAgo(serverNow() - dk.disk_at)}. CPU share is of all ${ncpu} cores.`
      : 'Disk space per stack is measured by the push agent every 15 minutes; it isn\'t available over SSH.';
  }

  $('#gpu-toggle').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      await apiPost(`/api/hosts/${enc}/gpu`, { enabled: btn.dataset.want === 'true' });
      await loadHost();
    } catch (err) {
      $('#gpu-state').hidden = false;
      $('#gpu-state').textContent = `Couldn't change the GPU setting: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  $('#docker-toggle').addEventListener('click', async (e) => {
    const btn = e.currentTarget;
    btn.disabled = true;
    try {
      await apiPost(`/api/hosts/${enc}/docker`, { enabled: btn.dataset.want === 'true' });
      await loadHost();
    } catch (err) {
      $('#docker-state').hidden = false;
      $('#docker-state').textContent = `Couldn't change the Docker setting: ${err.message}`;
    } finally {
      btn.disabled = false;
    }
  });

  // -- abnormalities: repeated journal errors, failed units, link drops, low battery ------
  // Each kind can be muted for this host (a laptop with no battery, say). Muted items
  // stay listed, dimmed, but stop counting towards the warning badge.
  const ABN_LABEL = { journal: 'journal errors', units: 'failed units', network: 'network', battery: 'battery' };
  const ABN_RANK = { critical: 0, error: 1, warning: 2, info: 3 };
  let abn = null;
  async function loadAbn() {
    try {
      abn = await api(`/api/hosts/${enc}/abnormalities`);
    } catch { return; } // the rest of the page doesn't depend on it
    drawAbn();
  }
  function drawAbn() {
    if (!abn) return;
    const showResolved = $('#abn-resolved').checked;
    const now = serverNow();
    const rows = abn.items
      .filter((i) => (i.active && !i.dismissed_until) || showResolved)
      .sort((a, b) => (b.active - a.active) || (ABN_RANK[a.severity] - ABN_RANK[b.severity]) || (b.last_seen - a.last_seen));
    const dismissable = abn.items.filter((i) => i.active && !i.dismissed_until && !i.muted && i.severity !== 'info');
    $('#abn-dismiss-all').hidden = dismissable.length < 2;
    $('#abn-count').textContent = abn.attention
      ? `${abn.attention} need${abn.attention === 1 ? 's' : ''} attention` : 'nothing needs attention';
    $('#abn-list').replaceChildren(...(rows.length ? rows.map((i) => h('div', {
      class: 'abn-row' + (i.muted || i.dismissed_until ? ' is-muted' : '') + (i.active ? '' : ' is-resolved'),
      'data-severity': i.severity,
    },
    h('span', { class: 'abn-badge', text: !i.active ? 'resolved' : i.dismissed_until ? 'dismissed' : i.severity }),
    h('div', { class: 'abn-body' },
      h('div', { class: 'abn-title', text: i.title }),
      i.detail ? h('div', { class: 'abn-detail', text: i.detail }) : null,
      h('div', { class: 'abn-meta muted', text: [
        ABN_LABEL[i.kind],
        i.count > 1 ? `${fmtNum(i.count)} times` : null,
        i.count > 1 ? `first ${fmtAgo(now - i.first_seen)}` : null,
        `last ${fmtAgo(now - i.last_seen)}`,
        i.muted ? 'muted' : null,
        i.dismissed_until ? `dismissed until ${fmtClock(i.dismissed_until, i.dismissed_until - now > 43200)}` : null,
      ].filter(Boolean).join(' · ') })),
    i.dismissed_until
      ? h('button', { class: 'btn abn-act', type: 'button', text: 'Restore', onclick: (e) => abnAct(e, { kind: i.kind, key: i.key, restore: true }) })
      : i.active && i.severity !== 'info'
        ? h('button', { class: 'btn abn-act', type: 'button', text: 'Dismiss', title: 'Hide for 24 hours; it comes back if it is still happening',
            onclick: (e) => abnAct(e, { kind: i.kind, key: i.key }) })
        : null)) : [h('p', { class: 'muted', text: 'Nothing abnormal.' })]));
    $('#abn-mutes').replaceChildren(...abn.kinds.map((k) => {
      const muted = abn.muted.includes(k);
      return h('button', {
        class: 'btn', type: 'button', 'aria-pressed': String(muted),
        text: `${muted ? 'Unmute' : 'Mute'} ${ABN_LABEL[k]}`,
        onclick: async (e) => {
          e.currentTarget.disabled = true;
          const err = $('#abn-error');
          try {
            await apiPost(`/api/hosts/${enc}/abnormal-mute`, { kind: k, muted: !muted });
            err.hidden = true;
            await loadAbn();
          } catch (ex) {
            err.hidden = false;
            err.textContent = `Couldn't change that setting: ${ex.message}`;
            e.currentTarget.disabled = false;
          }
        },
      });
    }));
  }
  async function abnAct(e, body) {
    const btn = e.currentTarget;
    btn.disabled = true;
    const err = $('#abn-error');
    try {
      await apiPost(`/api/hosts/${enc}/abnormal-dismiss`, body);
      err.hidden = true;
      await loadAbn();
    } catch (ex) {
      err.hidden = false;
      err.textContent = `Couldn't do that: ${ex.message}`;
      btn.disabled = false;
    }
  }
  $('#abn-dismiss-all').addEventListener('click', (e) => abnAct(e, { all: true }));
  $('#abn-resolved').addEventListener('change', drawAbn);

  function drawProcs() {
    const q = proc.filter.trim().toLowerCase();
    let rows = procData;
    if (q) {
      rows = rows.filter((p) => String(p.pid) === q
        || (p.name || '').toLowerCase().includes(q)
        || (p.cmd || '').toLowerCase().includes(q)
        || (p.user || '').toLowerCase().includes(q));
    }
    const { sortKey: key, sortDir: dir } = proc;
    rows = rows.slice().sort((a, b) => {
      const x = a[key], y = b[key];
      if (typeof x === 'number' && typeof y === 'number') return (x - y) * dir || a.pid - b.pid;
      return String(x ?? '').localeCompare(String(y ?? '')) * dir || a.pid - b.pid;
    });
    const shown = rows.slice(0, proc.limit);

    document.querySelectorAll('#proc-table th[data-sort]').forEach((th) => {
      if (th.dataset.sort === key) th.setAttribute('aria-sort', dir > 0 ? 'ascending' : 'descending');
      else th.removeAttribute('aria-sort');
    });
    $('#proc-count').textContent = host && host.tasks
      ? `${fmtNum(rows.length)} shown of ${fmtNum(host.tasks.total)}`
      : '';

    $('#proc-table tbody').replaceChildren(...shown.map((p) => {
      const cmd = p.cmd || p.name || '';
      const kernel = cmd.startsWith('[');
      return h('tr', null,
        h('td', { class: 'num', text: p.pid }),
        h('td', { text: p.user }),
        h('td', { class: 'num' + (p.cpu >= 50 ? ' hot' : ''), text: p.cpu.toFixed(1) }),
        h('td', { class: 'num' + (p.mem >= 20 ? ' hot' : ''), text: p.mem.toFixed(1) }),
        h('td', { class: 'num', text: fmtBytes(p.rss) }),
        h('td', { class: 'num', text: p.threads }),
        h('td', { text: p.state }),
        h('td', { class: 'num', text: fmtStarted(p.started) }),
        h('td', { class: 'cmd', title: cmd },
          kernel ? h('span', { class: 'pargs', text: cmd })
            : [h('span', { class: 'pname', text: p.name }), ' ', h('span', { class: 'pargs', text: cmd })]),
      );
    }));

    const more = $('#proc-more');
    more.hidden = rows.length <= shown.length;
    more.textContent = `Show all ${fmtNum(rows.length)} processes`;
  }

  function drawCharts() {
    if (!history) return;
    const x1 = zoom ? zoom.x1 : serverNow();
    const x0 = zoom ? zoom.x0 : x1 - state.range * 3600;
    const hours = (x1 - x0) / 3600;
    const m = history.metrics || [];
    // Never break lines for gaps shorter than a host needs to be marked offline.
    const minGap = Math.max(history.bucket * 3, (state.meta ? state.meta.stale_after : 60) * 1.5);
    const pick = (key) => m.filter((r) => r[key] != null).map((r) => ({ t: r.t, v: r[key] }));
    // Tooltip time: long ranges are averaged per hour or more, so a date
    // (plus the year for 6 months and up) is what the reader needs.
    const tipTime = (t) => {
      const d = new Date(t * 1000);
      if (history.bucket >= 86400) {
        return d.toLocaleDateString([], { month: 'short', day: 'numeric', year: hours >= 4380 ? 'numeric' : undefined });
      }
      return fmtClock(t, hours > 24 || !!zoom);
    };
    const pickAt = (span) => (t) => openMoment(t, span);
    const common = {
      x0, x1, minGap, tipTime, pick: chartPick && chartPick.t, onPick: pickAt(history.bucket),
      onZoom: zoomTo,
    };
    const fmtCount = (v) => (v == null ? '—' : (+v.toFixed(v < 10 ? 2 : 0)).toLocaleString());

    // Each card is either the line graph or a pie, per the Graph | Pie switch in
    // its header (remembered across hosts and visits). Pies use the same data
    // over the same range, as the average (storage: the latest sample).
    const views = loadPref('chartView', {});
    const spanText = zoom ? 'the zoomed span' : ({ 1: 'the last hour', 24: 'the last 24 hours', 168: 'the last 7 days', 720: 'the last 30 days', 4380: 'the last 6 months', 8760: 'the last year' }[state.range] || `the last ${state.range} hours`);
    const avg = (points) => {
      const v = points.filter((q) => q.t >= x0 && q.t <= x1).map((q) => q.v);
      return v.length ? v.reduce((a, b) => a + b, 0) / v.length : null;
    };
    const card = (id, title, lineOpts, pieOpts) => {
      const el = $('#chart-' + id);
      const bar = el.parentElement.querySelector('figcaption');
      let seg = bar.querySelector('.view-seg');
      if (!seg) {
        bar.append(seg = h('div', { class: 'seg view-seg', role: 'radiogroup', 'aria-label': `${title} view` },
          [['line', 'Graph'], ['pie', 'Pie']].map(([v, text]) => h('button', {
            type: 'button', role: 'radio', 'data-view': v, text,
            onclick: () => { savePref('chartView', { ...loadPref('chartView', {}), [id]: v }); drawCharts(); },
          }))));
      }
      const mode = views[id] === 'pie' ? 'pie' : 'line';
      seg.querySelectorAll('button').forEach((b) => b.setAttribute('aria-checked', String(b.dataset.view === mode)));
      if (mode === 'pie') pieChart(el, { title, ...pieOpts });
      else lineChart(el, { ...lineOpts });
    };

    const usage = [
      { label: 'CPU', slot: 1, points: pick('cpu') },
      { label: 'Memory', slot: 2, points: pick('mem') },
      { label: 'Disk busy', slot: 3, points: pick('disk_util') },
    ];
    // Hosts without swap get no swap line rather than a flat 0%.
    const swap = pick('swap');
    if (swap.length) usage.push({ label: 'Swap', slot: 4, points: swap });
    card('usage', 'Utilization', { ...common, title: 'Utilization', yMax: 100, fmt: fmtPct, series: usage }, {
      mode: 'fill', fmt: fmtPct, caption: `Average over ${spanText}`,
      series: usage.map((u) => ({ label: u.label, slot: u.slot, value: avg(u.points) })),
    });

    const storage = history.storage || {};
    const mounts = Object.keys(storage).sort().slice(0, 8);
    const storageSeries = mounts.map((mount, i) => ({
      label: mount, slot: i + 1,
      points: storage[mount].map((r) => ({ t: r.t, v: r.total ? (100 * r.used) / r.total : 0, extra: `${fmtBytes(r.used)} of ${fmtBytes(r.total)}` })),
    }));
    card('storage', 'Storage used', {
      ...common, title: 'Storage used', yMax: 100, fmt: fmtPct,
      minGap: Math.max(history.bucket, 300) * 3,
      onPick: pickAt(Math.max(history.bucket, 300)), // storage is sampled every 5 minutes
      series: storageSeries,
      empty: 'Storage is sampled every 5 minutes',
    }, {
      mode: 'fill', fmt: fmtPct, caption: 'Latest sample', empty: 'Storage is sampled every 5 minutes',
      series: storageSeries.map((q) => {
        const last = q.points[q.points.length - 1];
        return { label: q.label, slot: q.slot, value: last ? last.v : null, extra: last && last.extra };
      }),
    });

    const sharePie = (series, fmt) => ({
      mode: 'share', fmt, caption: `Share of the average over ${spanText}`,
      series: series.map((q) => ({ label: q.label, slot: q.slot, value: avg(q.points) })),
    });

    const diskio = [
      { label: 'Read', slot: 1, points: pick('disk_read') },
      { label: 'Write', slot: 2, points: pick('disk_write') },
    ];
    card('diskio', 'Disk I/O', { ...common, title: 'Disk I/O', bytes: true, fmt: fmtRate, series: diskio }, sharePie(diskio, fmtRate));

    const net = [
      { label: 'Received', slot: 1, points: pick('rx') },
      { label: 'Sent', slot: 2, points: pick('tx') },
    ];
    card('net', 'Network', { ...common, title: 'Network', bytes: true, fmt: fmtRate, series: net }, sharePie(net, fmtRate));

    const load = [
      { label: '1 min', slot: 1, points: pick('load1') },
      { label: '5 min', slot: 2, points: pick('load5') },
      { label: '15 min', slot: 3, points: pick('load15') },
    ];
    const ncores = (host && host.cpu && host.cpu.count) || 1;
    // Android won't let the agent read /proc/loadavg, so a phone has no load
    // average at all: the card goes rather than drawing a flat zero.
    $('#chart-load-card').hidden = host && host.cpu && host.load == null;
    if (!$('#chart-load-card').hidden) card('load', 'Load average', { ...common, title: 'Load average', count: true, fmt: fmtCount, series: load }, {
      mode: 'fill', fmt: fmtCount,
      caption: `Average over ${spanText}. A full ring is every one of ${ncores} core${ncores === 1 ? '' : 's'} busy`,
      series: load.map((q) => {
        const v = avg(q.points);
        return { label: q.label, slot: q.slot, value: v, pct: v == null ? null : (100 * v) / ncores, extra: v == null ? null : `${fmtPct((100 * v) / ncores)} of ${ncores} core${ncores === 1 ? '' : 's'}` };
      }),
    });

    const tempC = pick('temp');
    const temp = tempC.map((q) => ({ t: q.t, v: cToF(q.v) }));  // plotted in °F
    // A phone's battery temperature is its own reading, kept in its own table.
    const battTempC = ((phoneHistory || {}).battery || []).filter((r) => r.temp != null)
      .map((r) => ({ t: r.t, v: r.temp }));
    const tempSeries = [
      ...(temp.length ? [{ label: 'Hottest sensor', slot: 1, points: temp, avgC: avg(tempC) }] : []),
      ...(battTempC.length ? [{ label: 'Battery', slot: 2,
        points: battTempC.map((q) => ({ t: q.t, v: cToF(q.v) })), avgC: avg(battTempC) }] : []),
    ];
    $('#chart-temp-card').hidden = !tempSeries.length;
    if (tempSeries.length) {
      card('temp', 'Temperature', {
        ...common, title: 'Temperature', count: true, fmt: fmtF,
        series: tempSeries.map((q) => ({ label: q.label, slot: q.slot, points: q.points })),
      }, {
        // the ring uses the overview's fixed scale: 0-100 °C (32-212 °F)
        mode: 'fill', fmt: fmtTemp, caption: `Average over ${spanText}. A full ring is 212 °F`,
        series: tempSeries.map((q) => ({ label: q.label, slot: q.slot, value: q.avgC, pct: q.avgC })),
      });
    }

    // -- a phone's own charts: battery and signal ----------------------------
    const batt = ((phoneHistory || {}).battery || []).filter((r) => r.percent != null)
      .map((r) => ({ t: r.t, v: r.percent, extra: r.charging ? 'charging' : 'on battery' }));
    $('#chart-battery-card').hidden = !batt.length;
    if (batt.length) {
      card('battery', 'Battery', {
        ...common, title: 'Battery', yMax: 100, fmt: fmtPct,
        series: [{ label: 'Charge', slot: 1, points: batt }],
      }, {
        mode: 'fill', fmt: fmtPct, caption: `Average over ${spanText}`,
        series: [{ label: 'Charge', slot: 1, value: avg(batt) }],
      });
    }

    const signal = ((phoneHistory || {}).signal || []).filter((r) => r.dbm != null)
      .map((r) => ({ t: r.t, v: r.dbm, extra: signalWords(r.dbm) }));
    $('#chart-signal-card').hidden = !signal.length;
    if (signal.length) {
      const bars = ((phoneHistory || {}).signal || []).filter((r) => r.level != null);
      card('signal', 'Cellular signal', {
        // Signal strength is negative, so this chart needs a floor as well as a
        // ceiling; -120 to -60 dBm is the usable range of an LTE RSRP.
        ...common, title: 'Cellular signal', yRange: [-120, -60], yLabel: (v) => `${Math.round(v)} dBm`,
        fmt: fmtDbm, series: [{ label: 'Signal', slot: 1, points: signal }],
      }, {
        mode: 'fill', fmt: (v) => (v == null ? '—' : `${v.toFixed(1)}/4 bars`),
        caption: `Bars out of 4, averaged over ${spanText}`,
        series: [{ label: 'Signal', slot: 1, value: bars.length ? bars.reduce((a, r) => a + r.level, 0) / bars.length : null,
          pct: bars.length ? (100 * bars.reduce((a, r) => a + r.level, 0)) / bars.length / 4 : null }],
      });
    }

    // Only hosts whose agent reports GPU stats have these; turning them off stops new points.
    const gpu = [
      { label: 'GPU busy', slot: 1, points: pick('gpu') },
      { label: 'GPU memory', slot: 2, points: pick('gpu_mem') },
    ].filter((q) => q.points.length);
    $('#chart-gpu-card').hidden = !gpu.length;
    if (gpu.length) {
      card('gpu', 'GPU', { ...common, title: 'GPU', yMax: 100, fmt: fmtPct, series: gpu }, {
        mode: 'fill', fmt: fmtPct, caption: `Average over ${spanText}`,
        series: gpu.map((q) => ({ label: q.label, slot: q.slot, value: avg(q.points) })),
      });
    }

    const tasks = [
      { label: 'Processes', slot: 1, points: pick('procs') },
      { label: 'Threads', slot: 2, points: pick('threads') },
    ];
    card('tasks', 'Tasks', { ...common, title: 'Tasks', count: true, fmt: fmtCount, series: tasks }, sharePie(tasks, fmtCount));
  }

  // -- load peaks: the past week's load, and what was running at its busiest --

  let week = null;
  let pick = null;       // start of the selected 5-minute slot
  let pickUser = false;  // chosen by the user, so refreshes keep it
  let momentSeq = 0;

  async function loadPeaks() {
    const data = await api(`/api/hosts/${enc}/load`);
    week = data;
    if (frozen) return; // redrawn when going back to live
    const keep = pickUser && pick != null && week.t.includes(pick);
    const before = pick;
    if (!keep) pick = week.peaks.length ? week.peaks[0].t : null;
    drawPeaks();
    if (pick != null && (pick !== before || !$('#peak-moment').childElementCount)) loadMoment(pick);
    if (pick == null) $('#peak-moment').replaceChildren();
  }

  function selectMoment(t) {
    pick = t;
    pickUser = true;
    freeze(t);
    // Redrawing replaces the chart; keep keyboard focus on it.
    const refocus = $('#chart-peaks').contains(document.activeElement);
    drawPeaks();
    if (refocus) $('#chart-peaks svg').focus();
    loadMoment(t);
  }

  function drawPeaks() {
    if (!week) return;
    const n = week.t.length;
    const now = serverNow();
    const stats = $('#peak-stats');
    const chips = $('#peak-chips');
    if (!n) {
      stats.replaceChildren();
      chips.replaceChildren();
      $('#chart-peaks').replaceChildren(h('p', { class: 'muted', text: 'No load history yet. It fills in as the host reports.' }));
      return;
    }
    const recent = week.t.map((t, i) => [t, i]).filter(([t]) => t >= now - 72 * 3600).map(([, i]) => i);
    const avg3 = recent.length ? recent.reduce((a, i) => a + week.load[i], 0) / recent.length : null;
    const avgParts = {};
    for (const [k] of LOAD_PARTS) avgParts[k] = recent.reduce((a, i) => a + (week.parts[k][i] || 0), 0) / (recent.length || 1);
    const mostly = (parts) => { const top = topPart(parts); return top ? `mostly ${top[2]}` : 'idle'; };
    const loadTile = (label, load, sub) => {
      const lvl = loadLevel(load);
      const t = tile(label, fmtPct(load), lvl ? `${LEVEL_LABEL[lvl]} · ${sub}` : sub);
      if (lvl) t.classList.add(`is-${lvl}`);
      return t;
    };
    const hi = week.high1;
    const peak = week.peaks[0];
    stats.replaceChildren(
      loadTile('Load · 3-day average', avg3, avg3 == null ? 'no data in the past 3 days' : mostly(avgParts)),
      loadTile('1% high · 7 days', hi.load, `${mostly(hi.parts)} · busiest ${fmtSpan(hi.slots / 12)} averaged`),
      loadTile('Busiest 5 minutes', peak ? peak.load : null, peak ? fmtWhen(peak.t) : ''),
    );

    loadChart($('#chart-peaks'), { week, x0: now - week.days * 86400, x1: now, pick, onPick: selectMoment });

    chips.replaceChildren(
      h('span', { class: 'muted', text: 'Busiest times:' }),
      ...week.peaks.map((p) => h('button', {
        class: 'chip' + levelClass(p.load), type: 'button', 'aria-pressed': String(p.t === pick),
        onclick: () => selectMoment(p.t),
      }, fmtWhen(p.t), ' ', h('b', { text: (loadLevel(p.load) ? '⚠ ' : '') + fmtPct(p.load) }))));
  }

  async function loadMoment(t) {
    const seq = ++momentSeq;
    const panel = $('#peak-moment');
    panel.classList.add('loading');
    let m;
    try {
      m = await api(`/api/hosts/${enc}/moment?t=${t}&span=${week.slot}`);
    } finally {
      if (seq === momentSeq) panel.classList.remove('loading');
    }
    if (seq !== momentSeq) return;
    panel.replaceChildren(...momentView(m, host));
  }

  // -- click any point on the history charts: what was happening then --

  let chartPick = null; // {t, span}
  let chartPickSeq = 0;
  async function openMoment(t, span) {
    chartPick = { t, span };
    freeze(t);
    const card = $('#moment-card');
    const body = $('#moment-body');
    // Redrawing replaces the charts; keep keyboard focus where it was.
    const focused = document.activeElement && document.activeElement.closest && document.activeElement.closest('.chart');
    drawCharts();
    if (focused && focused.id) $(`#${focused.id} svg`)?.focus();
    card.hidden = false;
    body.classList.add('loading');
    const seq = ++chartPickSeq;
    try {
      const m = await api(`/api/hosts/${enc}/moment?t=${t}&span=${span}`);
      if (seq !== chartPickSeq) return;
      body.replaceChildren(...momentView(m, host));
    } catch (e) {
      if (seq === chartPickSeq) body.replaceChildren(h('p', { class: 'muted', text: `Couldn't load that time: ${e.message}` }));
    } finally {
      if (seq === chartPickSeq) body.classList.remove('loading');
    }
    if (!focused) card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  }
  function closeMoment() {
    chartPick = null;
    ++chartPickSeq;
    $('#moment-card').hidden = true;
  }
  $('#moment-close').addEventListener('click', () => {
    closeMoment();
    // Back to live, unless a picked load peak is still being looked at.
    if (pickUser) { freeze(pick); drawCharts(); } else unfreeze();
  });

  state.redraw = () => { drawCharts(); drawPeaks(); drawPhone(); };
  setupScanCard(name, () => host);
  every(5000, loadHost);
  every(30000, loadHistory);
  every(300000, loadPeaks);
  // The track only exists for phones; loadTrack returns straight away otherwise.
  every(15000, loadTrack);
}

// "5-minute", "42-minute", "3-hour"... for "N average".
function fmtSpanWord(secs) {
  if (secs < 60) return `${Math.round(secs)}-second`;
  if (secs < 3600) return `${Math.round(secs / 60)}-minute`;
  if (secs < 86400) return `${+(secs / 3600).toFixed(1)}-hour`;
  return `${+(secs / 86400).toFixed(1)}-day`;
}

// Everything about one stretch of time (from /api/hosts/{name}/moment):
// average stats, the load they add up to, and what was running at the
// busiest recorded moment in it.
function momentView(m, host) {
  const when = m.span >= 86400 ? `${fmtWhen(m.t)} – ${fmtWhen(m.t + m.span)}`
    : m.span >= 60 ? `${fmtWhen(m.t)}–${fmtClock(m.t + m.span, false)}`
      : new Date(m.t * 1000).toLocaleString([], { weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
  const st = m.stats;
  if (!st) {
    return [h('div', { class: 'moment-head' }, h('h3', { text: when })),
      h('p', { class: 'muted moment-note', text: 'No data was recorded for this time.' })];
  }
  const L = m.load;
  const kids = [
    h('div', { class: 'moment-head' },
      h('h3', { text: when }),
      h('span', { class: 'muted', text: 'load ' }), h('b', { text: fmtPct(L.load) }),
      h('span', { class: 'muted', text: ` (${fmtSpanWord(m.span)} average)` }), levelBadge(L.load)),
    loadTrack(L.parts, 'Load at this time', L.load),
    h('div', { class: 'moment-parts' },
      ...LOAD_PARTS.map(([k, name]) => h('div', { class: 'moment-part', 'data-part': k },
        h('span', { class: 'swatch' }),
        h('span', { text: name }),
        h('b', { text: L.values[k] == null ? '—' : `${fmtPct(L.values[k])} used` }),
        h('span', { class: 'muted', text: `${fmtPct(shareOf(L.parts[k], L.load))} of the load` })))),
  ];

  const n2 = (v) => (v == null ? '—' : (+v.toFixed(2)).toLocaleString());
  const mounts = (m.storage || []).filter((d) => d.total);
  const fullest = mounts.reduce((a, d) => (!a || d.used / d.total > a.used / a.total ? d : a), null);
  kids.push(h('div', { class: 'tiles moment-stats' },
    tile('CPU', fmtPct(st.cpu), host && host.platform === 'windows' ? '' : `load ${n2(st.load1)} ${n2(st.load5)} ${n2(st.load15)}`),
    tile('Memory', fmtPct(st.mem), st.swap == null ? 'no swap' : `swap ${fmtPct(st.swap)}`),
    tile('Disk I/O busy', fmtPct(st.disk_util), `read ${fmtRate(st.disk_read)} · write ${fmtRate(st.disk_write)}`),
    ...(st.temp != null ? [tile('Temperature', fmtTemp(st.temp), 'hottest sensor')] : []),
    tile('Network in', fmtRate(st.rx), `out ${fmtRate(st.tx)}`),
    tile('Storage (fullest)', fullest ? fmtPct((100 * fullest.used) / fullest.total) : fmtPct(st.storage),
      fullest ? `${fullest.mount} · ${fmtBytes(fullest.total - fullest.used)} free` : ''),
    tile('Tasks', st.procs == null ? '—' : fmtNum(Math.round(st.procs)), st.threads == null ? '' : `${fmtNum(Math.round(st.threads))} threads`)));

  const snap = m.snapshot;
  if (!snap) {
    kids.push(h('p', { class: 'muted moment-note', text: "What was running isn't recorded for this time. ServerStats "
      + 'keeps the busiest moment of every 5 minutes for 30 days, then of every hour, starting from when the server was updated to record it.' }));
    return kids;
  }
  const ncpu = snap.ncpu || (host && host.cpu && host.cpu.count) || 1;
  const procs = snap.processes || [];
  const byCpu = procs.slice().sort((a, b) => b.cpu - a.cpu).slice(0, 6).filter((p) => p.cpu > 0);
  const byMem = procs.slice().sort((a, b) => b.mem - a.mem).slice(0, 6).filter((p) => p.mem > 0);
  const procRow = (p, pct, value, part, title) => rankRow(part, p.name || String(p.pid), p.user, `${p.cmd || p.name} (PID ${p.pid})\n${title}`, pct, value);
  const lists = [
    rankList('Processes by CPU', 'Share of all cores', byCpu.map((p) => procRow(p, p.cpu / ncpu, fmtPct(p.cpu / ncpu), 'cpu',
      `${p.cpu.toFixed(0)}% of one core`))),
    rankList('Processes by memory', 'Share of RAM', byMem.map((p) => procRow(p, p.mem, fmtPct(p.mem), 'mem',
      `${fmtBytes(p.rss)} resident`))),
  ];
  if (snap.stacks && snap.stacks.length) {
    lists.push(
      rankList('Docker by CPU', 'Share of all cores', snap.stacks.slice().sort((a, b) => b.cpu - a.cpu).filter((x) => x.cpu > 0).map((x) =>
        rankRow('cpu', x.name, x.stack ? `${x.containers} container${x.containers > 1 ? 's' : ''}` : 'container',
          `${x.cpu.toFixed(0)}% of one core`, x.cpu / ncpu, fmtPct(x.cpu / ncpu)))),
      rankList('Docker by memory', 'Share of RAM', snap.stacks.slice().sort((a, b) => b.mem_percent - a.mem_percent).filter((x) => x.mem_percent > 0).map((x) =>
        rankRow('mem', x.name, fmtBytes(x.mem), `${fmtBytes(x.mem)} used`, x.mem_percent, fmtPct(x.mem_percent)))));
  }
  if ((snap.disks || []).length) {
    lists.push(rankList('Busiest disks', 'Time busy', snap.disks.map((d) => rankRow('disk_util', d.label, `${fmtRate(d.read_rate)} read · ${fmtRate(d.write_rate)} write`,
      `${d.label}: read ${fmtRate(d.read_rate)}, write ${fmtRate(d.write_rate)}`, d.util, fmtPct(d.util)))));
  }
  const within = m.span < 300 ? 'in the 5 minutes around this' : m.span <= 300 ? 'in these 5 minutes' : 'recorded in this span';
  kids.push(
    h('p', { class: 'moment-note' }, h('span', { class: 'muted', text: `What was running at the busiest moment ${within}, ` }),
      h('b', { text: m.span >= 86400 ? fmtWhen(snap.ts) : fmtClock(snap.ts, false) }),
      h('span', { class: 'muted', text: `, when load was ${fmtPct(snap.load)}:` })),
    h('div', { class: 'rank-grid' }, ...lists));
  return kids;
}

function fmtWhen(t) {
  return new Date(t * 1000).toLocaleString([], { weekday: 'short', month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit' });
}

// A short ranked list ("what was using the most X"), each row with a bar in
// its resource's color.
function rankList(title, unit, rows) {
  return h('div', { class: 'rank-list' },
    h('div', { class: 'rank-title' }, h('b', { text: title }), h('span', { class: 'muted', text: unit })),
    rows.length ? rows : h('p', { class: 'muted', text: 'Nothing notable' }));
}
function rankRow(part, name, sub, title, pct, value) {
  const m = meter(null, pct, title, null, value);
  m.dataset.part = part;
  return h('div', { class: 'rank-row', title },
    h('div', { class: 'rank-name' }, h('span', { class: 'pname', text: name }), sub ? h('span', { class: 'muted', text: ' ' + sub }) : null),
    m);
}

// -- load peaks chart: stacked areas per resource, 5-minute steps ------------

function loadChart(container, opts) {
  const { week, x0, x1, onPick } = opts;
  container.replaceChildren();
  const W = Math.max(container.clientWidth, 280);
  const H = 210;
  const M = { l: 44, r: 12, t: 12, b: 24 };
  const iw = W - M.l - M.r;
  const ih = H - M.t - M.b;
  const X = (t) => M.l + ((Math.min(Math.max(t, x0), x1) - x0) / (x1 - x0)) * iw;
  const Y = (v) => M.t + ih - (Math.min(Math.max(v, 0), 100) / 100) * ih;
  const slot = week.slot;
  const n = week.t.length;
  const hi = week.high1;

  const legend = h('div', { class: 'legend' },
    ...LOAD_PARTS.map(([k, name]) => h('span', { class: 'legend-item', 'data-part': k }, h('span', { class: 'swatch' }), name)),
    hi && h('span', { class: 'legend-item' }, h('span', { class: 'key key-dashed' }), '1% high ', h('b', { text: fmtPct(hi.load) })));
  container.append(legend);

  const root = svg('svg', {
    viewBox: `0 0 ${W} ${H}`, width: W, height: H, tabindex: 0, role: 'img',
    'aria-label': `Load over the past ${week.days} days, by resource. 1% high ${fmtPct(hi && hi.load)}. `
      + 'Use the arrow keys to move and Enter to see what was running.',
  });
  container.append(root);

  // 90-100%: the warning band
  root.append(svg('rect', { class: 'warn-zone', x: M.l, y: Y(100), width: iw, height: Y(90) - Y(100) }));
  for (const v of [0, 25, 50, 75, 100]) {
    root.append(svg('line', { class: v === 0 ? 'baseline' : 'grid', x1: M.l, x2: W - M.r, y1: Y(v), y2: Y(v) }));
    const label = svg('text', { class: 'tick', x: M.l - 8, y: Y(v) + 4, 'text-anchor': 'end' });
    label.textContent = `${v}%`;
    root.append(label);
  }
  timeAxis(root, { x0, x1, X, iw, W, M, H });

  // Contiguous runs of slots; a gap (host offline) breaks the areas.
  const runs = [];
  for (let i = 0; i < n; i++) {
    if (i && week.t[i] - week.t[i - 1] <= 3 * slot) runs[runs.length - 1].push(i);
    else runs.push([i]);
  }
  for (const run of runs) {
    const lower = run.map(() => 0);
    for (const [k] of LOAD_PARTS) {
      const upper = run.map((i, j) => lower[j] + (week.parts[k][i] || 0));
      let top = '', bottom = '';
      run.forEach((i, j) => {
        const xa = X(week.t[i]).toFixed(1), xb = X(week.t[i] + slot).toFixed(1);
        top += `${j ? 'L' : 'M'}${xa},${Y(upper[j]).toFixed(1)}L${xb},${Y(upper[j]).toFixed(1)}`;
        bottom = `L${xb},${Y(lower[j]).toFixed(1)}L${xa},${Y(lower[j]).toFixed(1)}` + bottom;
      });
      root.append(svg('path', { class: 'area', 'data-part': k, d: top + bottom + 'Z' }));
      upper.forEach((v, j) => { lower[j] = v; });
    }
  }

  if (hi) {
    const y = Y(hi.load);
    root.append(svg('line', { class: 'high-line', x1: M.l, x2: W - M.r, y1: y, y2: y }));
    const label = svg('text', { class: 'high-label', x: W - M.r - 4, y: y - 5, 'text-anchor': 'end' });
    label.textContent = `1% high ${fmtPct(hi.load)}`;
    root.append(label);
  }

  // Selected time
  if (opts.pick != null) {
    const x = X(opts.pick + slot / 2);
    const i = week.t.indexOf(opts.pick);
    root.append(svg('line', { class: 'pick-line', x1: x, x2: x, y1: M.t, y2: M.t + ih }));
    if (i >= 0) root.append(svg('circle', { class: 'pick-dot', cx: x, cy: Y(week.load[i]), r: 4.5 }));
  }

  // hover: crosshair + breakdown; click or Enter picks that time
  const cross = svg('line', { class: 'crosshair', y1: M.t, y2: M.t + ih, visibility: 'hidden' });
  const hit = svg('rect', { x: M.l, y: M.t, width: iw, height: ih, fill: 'transparent', class: 'hit' });
  root.append(cross, hit);
  const tip = $('#tooltip');
  let idx = -1;

  function show(i, clientX, clientY) {
    if (!n) return;
    idx = Math.max(0, Math.min(n - 1, i));
    const t = week.t[idx];
    const x = X(t + slot / 2);
    cross.setAttribute('x1', x);
    cross.setAttribute('x2', x);
    cross.setAttribute('visibility', 'visible');
    tip.replaceChildren(
      h('div', { class: 'tt-time', text: `${fmtWhen(t)}–${fmtClock(t + slot, false)}` }),
      h('div', { class: 'tt-row' }, h('span', { class: 'key key-blank' }), h('b', { text: fmtPct(week.load[idx]) }),
        h('span', { text: loadLevel(week.load[idx]) ? `Load · ${LEVEL_LABEL[loadLevel(week.load[idx])]}` : 'Load' })),
      ...LOAD_PARTS.map(([k, name]) => h('div', { class: 'tt-row', 'data-part': k },
        h('span', { class: 'swatch' }), h('b', { text: fmtPct(shareOf(week.parts[k][idx], week.load[idx])) }),
        h('span', { text: `${name}'s share · ${fmtPct(week.values[k][idx])} used` }))),
      h('div', { class: 'tt-hint', text: 'Click to see what was running' }));
    tip.hidden = false;
    const rect = root.getBoundingClientRect();
    if (clientX == null) {
      clientX = rect.left + (x / W) * rect.width;
      clientY = rect.top + M.t;
    }
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let left = clientX + 14;
    if (left + tw > window.innerWidth - 8) left = clientX - tw - 14;
    tip.style.left = Math.max(8, left) + 'px';
    tip.style.top = Math.max(8, Math.min(clientY - th / 2, window.innerHeight - th - 8)) + 'px';
  }
  function hide() {
    idx = -1;
    tip.hidden = true;
    cross.setAttribute('visibility', 'hidden');
  }
  function nearest(clientX) {
    const rect = root.getBoundingClientRect();
    const t = x0 + ((((clientX - rect.left) / rect.width) * W - M.l) / iw) * (x1 - x0) - slot / 2;
    let best = 0;
    for (let i = 1; i < n; i++) if (Math.abs(week.t[i] - t) < Math.abs(week.t[best] - t)) best = i;
    return best;
  }

  hit.addEventListener('pointermove', (e) => show(nearest(e.clientX), e.clientX, e.clientY));
  hit.addEventListener('pointerleave', hide);
  hit.addEventListener('click', (e) => { const i = nearest(e.clientX); hide(); onPick(week.t[i]); });
  root.addEventListener('focus', () => show(opts.pick != null ? week.t.indexOf(opts.pick) : n - 1));
  root.addEventListener('blur', hide);
  root.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      e.preventDefault();
      show((idx < 0 ? n - 1 : idx) + (e.key === 'ArrowLeft' ? -1 : 1));
    } else if (e.key === 'Enter' && idx >= 0) {
      e.preventDefault();
      onPick(week.t[idx]);
    } else if (e.key === 'Escape') {
      hide();
    }
  });
}

// How far the phone travelled along a track, in metres. Fixes are a few metres
// apart, so flat distances between neighbours add up accurately.
function trackLength(track) {
  const fixes = (track && track.fixes) || [];
  let total = 0;
  for (let i = 1; i < fixes.length; i++) {
    const a = fixes[i - 1], b = fixes[i];
    const dy = (b.lat - a.lat) * M_PER_DEG_LAT;
    const dx = (b.lon - a.lon) * M_PER_DEG_LON * Math.cos(((a.lat + b.lat) / 2 * Math.PI) / 180);
    total += Math.sqrt(dx * dx + dy * dy);
  }
  return total;
}

// -- the GPS track, drawn without map tiles ----------------------------------
//
// The page sends a strict Content-Security-Policy and has no build step, so
// there are no external tiles and no mapping library: the track is an SVG
// polyline over a metric grid with a scale bar. For "where was the drone", a
// route with distances on it is what matters; for "what street was it over",
// the download buttons hand the same fixes to a real mapping tool as GPX.
//
// Positions are projected flat, which is accurate to well under a metre over
// the few kilometres a track like this covers: east-west metres shrink by
// cos(latitude), and the aspect ratio is kept so the shape of the route is the
// shape on the ground.
const M_PER_DEG_LAT = 110574;
const M_PER_DEG_LON = 111320;

function projectFixes(fixes) {
  const lat0 = fixes.reduce((a, f) => a + f.lat, 0) / fixes.length;
  const lon0 = fixes.reduce((a, f) => a + f.lon, 0) / fixes.length;
  const kx = M_PER_DEG_LON * Math.cos((lat0 * Math.PI) / 180);
  return fixes.map((f) => ({ ...f, mx: (f.lon - lon0) * kx, my: (f.lat - lat0) * M_PER_DEG_LAT }));
}

// A grid spacing that gives a handful of lines across the view, in whole
// metres or kilometres people recognise.
function gridStep(metres) {
  const steps = [1, 2, 5, 10, 20, 50, 100, 200, 500, 1000, 2000, 5000, 10000, 20000, 50000, 100000];
  return steps.find((v) => metres / v <= 6) || steps[steps.length - 1];
}

// -- optional map tiles ------------------------------------------------------
// Off unless the operator set settings.map_tiles, which also adds the tile host
// to the page's img-src. With tiles the map switches to Web Mercator, the
// projection the tiles themselves are drawn in, so the two line up.
const TILE = 256;
// The backdrops an Android host's track can be drawn on. Whichever of the two
// tile layers the operator configured are offered, plus "Plain", which is the
// grid in metres and asks no tile host for anything. The switch only appears
// when there is something to switch to.
const LAYERS = [
  { id: 'map', label: 'Map', hint: 'Map tiles', url: 'map_tiles', credit: 'map_attribution' },
  { id: 'satellite', label: 'Satellite', hint: 'Satellite imagery',
    url: 'map_satellite', credit: 'map_satellite_attribution' },
];
const tileLayers = () => LAYERS.filter((l) => !!(state.meta && state.meta[l.url]));
const tilesConfigured = () => tileLayers().length > 0;
let mapView = loadPref('mapView', 'map');
// The chosen layer, or null for the plain grid -- which is also what you get if
// the one this browser remembers is no longer configured.
const currentLayer = () => tileLayers().find((l) => l.id === mapView) || null;
const tileTemplate = () => { const l = currentLayer(); return l ? state.meta[l.url] : ''; };
const tileCredit = () => { const l = currentLayer(); return (l && state.meta[l.credit]) || ''; };
const MAX_TILES = 80;          // a screenful; never a whole continent of requests
const MAX_ZOOM = 19;
const MIN_ZOOM = 2;
// A ring of tiles beyond the edges, so a drag reveals map rather than white.
const OVERSCAN = 1;

// Where the map is looking. `z` null means "fit the track", which is what you
// get until you touch the controls and again after Fit; once set it is an
// absolute zoom, so the view doesn't drift as new fixes arrive. ox/oy pan the
// view in screen pixels. Kept outside the draw so the 15 s refresh, and
// switching Map/Satellite/Plain, don't throw the view away.
const mapView0 = () => ({ z: null, ox: 0, oy: 0, zEff: null });
let mapAt = mapView0();
const resetMapView = () => { mapAt = mapView0(); };
// True while a drag is in flight: the refresh must not replace the node underfoot.
let mapDragging = false;

// Zoom by `d` steps, keeping whatever is under (sx, sy) where it is. Panning is
// a screen offset, so a zoom by a factor k moves it the same way it moves the
// point: solve s' = s for the new offset and this falls out.
function mapZoomBy(d, sx, sy, W, H) {
  const from = mapAt.z == null ? mapAt.zEff : mapAt.z;
  if (from == null) return false;
  const to = Math.min(Math.max(Math.round(from) + d, MIN_ZOOM), MAX_ZOOM);
  if (to === Math.round(from)) return false;        // already at the end of the range
  const k = 2 ** (to - Math.round(from));
  mapAt = {
    z: to,
    ox: (1 - k) * (sx - W / 2) + k * mapAt.ox,
    oy: (1 - k) * (sy - H / 2) + k * mapAt.oy,
    zEff: to,
  };
  return true;
}

// Web Mercator, in pixels at a given zoom.
const mercX = (lon, z) => ((lon + 180) / 360) * TILE * 2 ** z;
const mercY = (lat, z) => {
  const r = (Math.min(Math.max(lat, -85.05), 85.05) * Math.PI) / 180;
  return ((1 - Math.log(Math.tan(r) + 1 / Math.cos(r)) / Math.PI) / 2) * TILE * 2 ** z;
};
// How many metres one pixel covers, for the scale bar.
const mercMetres = (lat, z) => (156543.03392 * Math.cos((lat * Math.PI) / 180)) / 2 ** z;

// The largest zoom at which the track still fits the viewport, tiles capped.
function fitZoom(fixes, w, h, pad) {
  const lats = fixes.map((f) => f.lat), lons = fixes.map((f) => f.lon);
  const [la0, la1] = [Math.min(...lats), Math.max(...lats)];
  const [lo0, lo1] = [Math.min(...lons), Math.max(...lons)];
  for (let z = MAX_ZOOM; z > 0; z--) {
    const padPx = pad / mercMetres((la0 + la1) / 2, z);
    const dx = Math.abs(mercX(lo1, z) - mercX(lo0, z)) + 2 * padPx;
    const dy = Math.abs(mercY(la0, z) - mercY(la1, z)) + 2 * padPx;
    if (dx <= w && dy <= h) return z;   // tileLayer caps how many tiles that costs
  }
  return 1;
}

// The tile images covering the view, as <image> elements placed in it.
function tileLayer(tpl, z, left, top, w, h) {
  const g = svg('g', { class: 'map-tiles' });
  const n = 2 ** z;
  const x0 = Math.floor(left / TILE) - OVERSCAN, x1 = Math.floor((left + w) / TILE) + OVERSCAN;
  const y0 = Math.floor(top / TILE) - OVERSCAN, y1 = Math.floor((top + h) / TILE) + OVERSCAN;
  const subs = ['a', 'b', 'c'];
  let i = 0;
  for (let ty = y0; ty <= y1; ty++) {
    if (ty < 0 || ty >= n) continue;
    for (let tx = x0; tx <= x1; tx++) {
      if (++i > MAX_TILES) return g;
      const url = tpl.replace('{z}', z).replace('{x}', ((tx % n) + n) % n).replace('{y}', ty)
        .replace('{s}', subs[Math.abs(tx + ty) % subs.length]);
      g.append(svg('image', {
        href: url, x: tx * TILE - left, y: ty * TILE - top, width: TILE, height: TILE,
        decoding: 'async', 'aria-hidden': 'true',
      }));
    }
  }
  return g;
}

// The same track over map tiles. Everything about the route is drawn exactly as
// it is without them; only the projection and the backdrop differ.
function tiledMap(container, opts, fixes) {
  const { track, host } = opts;
  const tpl = tileTemplate();
  const W = Math.max(container.clientWidth, 280);
  const H = Math.max(Math.min(Math.round(W * 0.62), 520), 240);
  const last = fixes[fixes.length - 1];
  // Fit the track, unless this browser has zoomed: then an absolute zoom, so
  // new fixes arriving don't shift the view out from under you.
  const z = mapAt.z == null
    ? fitZoom(fixes, W, H, Math.max(last.accuracy || 0, 20))
    : Math.min(Math.max(mapAt.z, MIN_ZOOM), MAX_ZOOM);
  mapAt.zEff = z;
  const px = fixes.map((f) => ({ ...f, px: mercX(f.lon, z), py: mercY(f.lat, z) }));
  const end = px[px.length - 1];   // the latest fix, projected
  const xs = px.map((p) => p.px), ys = px.map((p) => p.py);
  const left = (Math.min(...xs) + Math.max(...xs)) / 2 - W / 2 - mapAt.ox;
  const top = (Math.min(...ys) + Math.max(...ys)) / 2 - H / 2 - mapAt.oy;
  const X = (p) => p.px - left;
  const Y = (p) => p.py - top;
  const mPerPx = mercMetres(last.lat, z);

  const root = svg('svg', {
    viewBox: `0 0 ${W} ${H}`, width: W, height: H, tabindex: 0, role: 'img', class: 'track',
    'aria-label': `GPS track of ${host}: ${fixes.length} fixes, latest ${fmtLatLon(last.lat, last.lon)}`,
  });
  container.append(root);
  root.append(tileLayer(tpl, z, left, top, W, H));

  if (end.accuracy) {
    root.append(svg('circle', { class: 'map-accuracy', cx: X(end), cy: Y(end),
      r: Math.max(end.accuracy / mPerPx, 2) }));
  }
  // drawn twice: a pale casing under the line, so it reads over any tile
  const points = px.map((p) => `${X(p).toFixed(1)},${Y(p).toFixed(1)}`).join(' ');
  root.append(svg('polyline', { class: 'map-casing', points }));
  root.append(svg('polyline', { class: 'map-track', points }));
  if (px.length <= 600) {
    for (const p of px.slice(0, -1)) root.append(svg('circle', { class: 'map-dot', cx: X(p), cy: Y(p), r: 1.8 }));
  }
  root.append(svg('circle', { class: 'map-start', cx: X(px[0]), cy: Y(px[0]), r: 4 }));
  root.append(svg('circle', { class: 'map-last', cx: X(end), cy: Y(end), r: 5.5 }));
  if (end.bearing != null && end.speed) {
    const a = ((end.bearing - 90) * Math.PI) / 180;
    root.append(svg('line', { class: 'map-heading', x1: X(end), y1: Y(end),
      x2: X(end) + Math.cos(a) * 18, y2: Y(end) + Math.sin(a) * 18 }));
  }

  // scale bar, in whole metres or kilometres
  const barMetres = gridStep((W / 4) * mPerPx);
  const barPx = barMetres / mPerPx;
  const by = H - 14;
  // Cased like the track: satellite imagery is dark and busy, and a bare hairline
  // scale bar disappears into it.
  const bar = [[12, 12 + barPx, by, by], [12, 12, by - 4, by + 4],
               [12 + barPx, 12 + barPx, by - 4, by + 4]];
  for (const cls of ['map-scale-casing', 'map-scale']) {
    for (const [x1, x2, y1, y2] of bar) root.append(svg('line', { class: cls, x1, x2, y1, y2 }));
  }
  const label = svg('text', { class: 'map-label', x: 12 + barPx + 6, y: by + 4 });
  label.textContent = fmtMetres(barMetres);
  root.append(label);
  // The tile provider's attribution: their terms ask for it, so it is on the map.
  const credit = tileCredit();
  if (credit) {
    const c = svg('text', { class: 'map-credit', x: W - 8, y: H - 6, 'text-anchor': 'end' });
    c.textContent = credit;
    root.append(c);
  }

  trackHover(root, px, X, Y, W, H);
  mapControls(container, root, W, H, z);
}

function trackMap(container, opts) {
  const { track, host } = opts;
  const fixes = (track && track.fixes) || [];
  // The 15 s refresh must not pull the map out from under a drag.
  if (mapDragging) return;
  // How the controls redraw after a zoom or a pan: same data, new view.
  container.redrawMap = () => trackMap(container, opts);
  // A redraw throws away the node that had focus, so zooming from the keyboard
  // would work exactly once. Remember what was focused and put it back.
  const active = document.activeElement;
  container.refocus = container.contains(active)
    ? (active.closest('.map-zoom') ? active.getAttribute('aria-label') : 'map')
    : null;
  container.replaceChildren();
  if (!fixes.length) {
    container.append(h('p', { class: 'muted', text: opts.empty || 'No GPS fixes in this range.' }));
    return;
  }
  if (tileTemplate()) return tiledMap(container, opts, fixes);

  const W = Math.max(container.clientWidth, 280);
  const H = Math.max(Math.min(Math.round(W * 0.62), 520), 240);
  const M = 34; // room for the axis labels
  const pts = projectFixes(fixes);
  const last = pts[pts.length - 1];
  // The view has to hold the route and the accuracy circle around its last point.
  const pad = Math.max(last.accuracy || 0, 0);
  const xs = pts.map((p) => p.mx), ys = pts.map((p) => p.my);
  let [x0, x1] = [Math.min(...xs) - pad, Math.max(...xs) + pad];
  let [y0, y1] = [Math.min(...ys) - pad, Math.max(...ys) + pad];
  // A phone that hasn't moved is a point, not a route: show it at a readable
  // scale instead of dividing by a span of zero.
  const span = Math.max(x1 - x0, y1 - y0, 20);
  const cx = (x0 + x1) / 2, cy = (y0 + y1) / 2;
  const iw = W - 2 * M, ih = H - 2 * M;
  // One scale for both axes, so the route isn't stretched. Untouched, the view
  // fits the track exactly as it always has; once zoomed, the scale comes from
  // the same zoom levels the tiled map uses, so switching backdrop keeps the
  // view you were looking at.
  const fitScale = Math.min(iw, ih) / (span * 1.08);
  const zOf = (sc) => Math.log2(156543.03392 * Math.cos((last.lat * Math.PI) / 180) * sc);
  mapAt.zEff = mapAt.z == null ? zOf(fitScale) : mapAt.z;
  const scale = mapAt.z == null
    ? fitScale
    : 1 / mercMetres(last.lat, Math.min(Math.max(mapAt.z, MIN_ZOOM), MAX_ZOOM));
  const X = (m) => W / 2 + (m - cx) * scale + mapAt.ox;
  const Y = (m) => H / 2 - (m - cy) * scale + mapAt.oy;   // north is up

  const root = svg('svg', {
    viewBox: `0 0 ${W} ${H}`, width: W, height: H, tabindex: 0, role: 'img', class: 'track',
    'aria-label': `GPS track of ${host}: ${fixes.length} fixes, latest ${fmtLatLon(last.lat, last.lon)}`,
  });
  container.append(root);

  // Grid and scale bar follow what is actually in view, not the extent of the
  // track: zoomed in, a grid spaced for the whole route would be off the edges.
  const mAtX = (x) => cx + (x - W / 2 - mapAt.ox) / scale;
  const mAtY = (y) => cy + (H / 2 + mapAt.oy - y) / scale;
  const step = gridStep(Math.min(W - 2 * M, H - 2 * M) / scale);
  const grid = svg('g', { class: 'map-grid' });
  for (let m = Math.ceil(mAtX(M) / step) * step; m <= mAtX(W - M); m += step) {
    grid.append(svg('line', { class: 'grid', x1: X(m), x2: X(m), y1: M, y2: H - M }));
  }
  for (let m = Math.ceil(mAtY(H - M) / step) * step; m <= mAtY(M); m += step) {
    grid.append(svg('line', { class: 'grid', x1: M, x2: W - M, y1: Y(m), y2: Y(m) }));
  }
  root.append(grid);

  // accuracy of the latest fix: how big the circle the phone could be anywhere in
  if (last.accuracy) {
    root.append(svg('circle', { class: 'map-accuracy', cx: X(last.mx), cy: Y(last.my), r: Math.max(last.accuracy * scale, 2) }));
  }

  // the route itself
  root.append(svg('polyline', { class: 'map-track', points: pts.map((p) => `${X(p.mx).toFixed(1)},${Y(p.my).toFixed(1)}`).join(' ') }));
  // every fix as a dot, as long as that stays readable
  if (pts.length <= 600) {
    for (const p of pts.slice(0, -1)) root.append(svg('circle', { class: 'map-dot', cx: X(p.mx), cy: Y(p.my), r: 1.8 }));
  }
  const first = pts[0];
  root.append(svg('circle', { class: 'map-start', cx: X(first.mx), cy: Y(first.my), r: 4 }));
  root.append(svg('circle', { class: 'map-last', cx: X(last.mx), cy: Y(last.my), r: 5.5 }));
  // which way it was heading at the end
  if (last.bearing != null && last.speed) {
    const a = ((last.bearing - 90) * Math.PI) / 180;
    root.append(svg('line', { class: 'map-heading', x1: X(last.mx), y1: Y(last.my),
      x2: X(last.mx) + Math.cos(a) * 18, y2: Y(last.my) + Math.sin(a) * 18 }));
  }

  // scale bar, north arrow
  const barMetres = gridStep((W / 4) / scale);
  const barPx = barMetres * scale;
  const by = H - 14;
  root.append(svg('line', { class: 'map-scale', x1: M, x2: M + barPx, y1: by, y2: by }));
  root.append(svg('line', { class: 'map-scale', x1: M, x2: M, y1: by - 4, y2: by + 4 }));
  root.append(svg('line', { class: 'map-scale', x1: M + barPx, x2: M + barPx, y1: by - 4, y2: by + 4 }));
  const scaleLabel = svg('text', { class: 'tick', x: M + barPx + 6, y: by + 4 });
  scaleLabel.textContent = fmtMetres(barMetres);
  root.append(scaleLabel);
  const north = svg('text', { class: 'map-north', x: W - M + 8, y: M + 4, 'text-anchor': 'end' });
  north.textContent = '↑ N';
  root.append(north);

  trackHover(root, pts, (p) => X(p.mx), (p) => Y(p.my), W, H);
  mapControls(container, root, W, H, mapAt.zEff);
}

// Zoom and pan, on whichever backdrop is showing. The buttons are the whole
// feature on their own -- drag, wheel and the keys are shortcuts for people who
// expect a map to behave like one. Nothing here fetches: it redraws from the
// track already loaded, and only the tiled backdrop then asks for new squares.
function mapControls(container, root, W, H, z) {
  const redraw = () => container.redrawMap && container.redrawMap();
  const zoomBy = (d, sx = W / 2, sy = H / 2) => {
    if (mapZoomBy(d, sx, sy, W, H)) redraw();
  };
  // Where a pointer is in the map's own coordinates, whatever the page zoom or
  // the width the SVG was scaled to.
  const at = (e) => {
    const r = root.getBoundingClientRect();
    return [((e.clientX - r.left) / r.width) * W, ((e.clientY - r.top) / r.height) * H];
  };

  const fitted = mapAt.z == null && !mapAt.ox && !mapAt.oy;
  const btn = (label, title, on, disabled) => {
    const b = h('button', { type: 'button', class: 'btn btn-quiet', text: label,
      title, 'aria-label': title, onclick: on });
    if (disabled) b.disabled = true;
    return b;
  };
  container.append(h('div', { class: 'map-zoom' },
    btn('\u2212', 'Zoom out', () => zoomBy(-1), Math.round(z) <= MIN_ZOOM),
    btn('+', 'Zoom in', () => zoomBy(1), Math.round(z) >= MAX_ZOOM),
    btn('Fit', 'Fit the whole track', () => { resetMapView(); redraw(); }, fitted)));

  // Drag to pan. The whole picture is shifted with a transform while the
  // pointer is down -- no redraw, so no tile request per mouse-move -- and the
  // move is committed to the view when it is let go.
  let from = null;
  root.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    from = at(e);
    mapDragging = true;
    root.classList.add('dragging');
    $('#tooltip').hidden = true;
    root.setPointerCapture(e.pointerId);
  });
  root.addEventListener('pointermove', (e) => {
    if (!from) return;
    const [x, y] = at(e);
    root.style.transform = `translate(${((x - from[0]) / W) * 100}%, ${((y - from[1]) / H) * 100}%)`;
  });
  const drop = (e) => {
    if (!from) return;
    const [x, y] = at(e);
    const [dx, dy] = [x - from[0], y - from[1]];
    from = null;
    mapDragging = false;
    root.classList.remove('dragging');
    root.style.transform = '';
    if (Math.abs(dx) > 1 || Math.abs(dy) > 1) {
      // Panning past the track in every direction is just getting lost: allow a
      // viewport of slack around it and no more.
      mapAt.ox = Math.min(Math.max(mapAt.ox + dx, -2 * W), 2 * W);
      mapAt.oy = Math.min(Math.max(mapAt.oy + dy, -2 * H), 2 * H);
      if (mapAt.z == null) mapAt.z = Math.round(z);   // panning pins the zoom too
      redraw();
    }
  };
  root.addEventListener('pointerup', drop);
  root.addEventListener('pointercancel', drop);

  // Wheel zooms only with ctrl (or cmd) held, so rolling down the dashboard
  // over the map scrolls the page instead of diving into the ground.
  root.addEventListener('wheel', (e) => {
    if (!(e.ctrlKey || e.metaKey)) {
      const hint = container.querySelector('.map-hint');
      if (hint) {
        hint.classList.add('show');
        clearTimeout(hint.timer);
        hint.timer = setTimeout(() => hint.classList.remove('show'), 1600);
      }
      return;
    }
    e.preventDefault();
    const [x, y] = at(e);
    zoomBy(e.deltaY < 0 ? 1 : -1, x, y);
  }, { passive: false });
  root.addEventListener('dblclick', (e) => { const [x, y] = at(e); zoomBy(1, x, y); });

  // The map already takes focus for the tooltip; give it the usual keys too.
  root.addEventListener('keydown', (e) => {
    const step = 40;
    const keys = { ArrowLeft: [step, 0], ArrowRight: [-step, 0], ArrowUp: [0, step], ArrowDown: [0, -step] };
    if (e.key === '+' || e.key === '=') zoomBy(1);
    else if (e.key === '-' || e.key === '_') zoomBy(-1);
    else if (e.key === '0') { resetMapView(); redraw(); }
    else if (keys[e.key]) {
      if (mapAt.z == null) mapAt.z = Math.round(z);
      mapAt.ox += keys[e.key][0];
      mapAt.oy += keys[e.key][1];
      redraw();
    } else return;
    e.preventDefault();
  });

  container.append(h('div', { class: 'map-hint', text: 'Hold Ctrl (or \u2318) and scroll to zoom' }));

  if (container.refocus) {
    const back = container.refocus === 'map'
      ? root
      : container.querySelector(`.map-zoom button[aria-label="${container.refocus}"]`);
    // A disabled button can't take it back: the map itself is the next best home.
    if (back && !back.disabled) back.focus({ preventScroll: true });
    else root.focus({ preventScroll: true });
    container.refocus = null;
  }
}

// Hover (or tap): the nearest fix, with its time, position, speed and accuracy.
// Shared by both maps; X and Y place a fix in whichever projection is in use.
function trackHover(root, pts, X, Y, W, H) {
  const hover = svg('circle', { class: 'map-hover', r: 6, visibility: 'hidden' });
  const hit = svg('rect', { x: 0, y: 0, width: W, height: H, fill: 'transparent', class: 'hit' });
  root.append(hover, hit);
  const tip = $('#tooltip');
  const nearest = (px, py) => pts.reduce((best, p) => {
    const d = (X(p) - px) ** 2 + (Y(p) - py) ** 2;
    return !best || d < best.d ? { p, d } : best;
  }, null);

  function show(e) {
    if (mapDragging) return;   // panning, not pointing at a fix
    const box = root.getBoundingClientRect();
    const px = ((e.clientX - box.left) / box.width) * W;
    const py = ((e.clientY - box.top) / box.height) * H;
    const found = nearest(px, py);
    if (!found) return;
    const p = found.p;
    hover.setAttribute('cx', X(p));
    hover.setAttribute('cy', Y(p));
    hover.setAttribute('visibility', 'visible');
    tip.replaceChildren(
      h('div', { class: 'tip-title', text: fmtClock(p.ts, true) }),
      h('div', null, fmtLatLon(p.lat, p.lon)),
      h('div', { class: 'muted' }, [p.accuracy != null && `±${fmtMetres(p.accuracy)}`,
        p.alt != null && `${Math.round(p.alt)} m up`, p.speed != null && fmtSpeed(p.speed),
        p.provider].filter(Boolean).join(' · ')));
    tip.hidden = false;
    tip.style.left = `${Math.min(e.clientX + 14, innerWidth - 240)}px`;
    tip.style.top = `${e.clientY + 14}px`;
  }
  hit.addEventListener('pointermove', show);
  hit.addEventListener('pointerdown', show);
  hit.addEventListener('pointerleave', () => { hover.setAttribute('visibility', 'hidden'); tip.hidden = true; });
}

// -- line chart --------------------------------------------------------------

function niceStep(raw) {
  const mag = 10 ** Math.floor(Math.log10(raw));
  const n = raw / mag;
  return (n <= 1 ? 1 : n <= 2 ? 2 : n <= 2.5 ? 2.5 : n <= 5 ? 5 : 10) * mag;
}

function yScale(max, opts) {
  // A statistic that lives below zero (cellular signal, in dBm) needs a floor
  // as well as a ceiling, so `yRange` gives both and the baseline is the floor.
  if (opts.yRange) {
    const [lo, hi] = opts.yRange;
    const step = (hi - lo) / 4;
    return { bottom: lo, top: hi, ticks: [0, 1, 2, 3, 4].map((i) => lo + i * step),
             label: opts.yLabel || ((v) => `${Math.round(v)}`) };
  }
  if (opts.yMax) {
    const step = opts.yMax / 4;
    return { top: opts.yMax, ticks: [0, 1, 2, 3, 4].map((i) => i * step), label: (v) => `${+v.toFixed(1)}%` };
  }
  if (opts.count) {
    max = Math.max(max, 1);
    const step = niceStep(max / 4);
    const top = Math.ceil(max / step) * step;
    const ticks = [];
    for (let v = 0; v <= top + 1e-9; v += step) ticks.push(v);
    return { top, ticks, label: (v) => (+v.toFixed(2)).toLocaleString() };
  }
  // Byte rates: pick a binary unit first so ticks land on round numbers of it.
  max = Math.max(max, 1024);
  const k = Math.min(Math.floor(Math.log(max) / Math.log(1024)), UNITS.length - 1);
  const unit = 1024 ** k;
  const step = niceStep(max / unit / 4);
  const top = Math.ceil(max / unit / step) * step;
  const ticks = [];
  for (let v = 0; v <= top + 1e-9; v += step) ticks.push(v * unit);
  return { top: top * unit, ticks, label: (v) => `${+(v / unit).toFixed(2)} ${UNITS[k]}/s` };
}

// Typical spacing between samples. Lines only break for gaps well beyond it,
// so a host polled every few minutes still draws as a line while a real
// outage shows up as a gap.
function cadence(times) {
  const steps = [];
  for (let i = 1; i < times.length; i++) steps.push(times[i] - times[i - 1]);
  if (!steps.length) return 0;
  steps.sort((a, b) => a - b);
  return steps[(steps.length - 1) >> 1]; // lower median: few samples shouldn't bridge a real gap
}

const TIME_STEPS = [60, 120, 300, 600, 900, 1800, 3600, 7200, 10800, 14400, 21600, 43200, 86400, 172800, 259200, 604800, 1209600];
const MIN_TICK_GAP = 76; // px between x-axis labels

// x axis: steps aligned to local time (months for long ranges)
function timeAxis(root, { x0, x1, X, iw, W, M, H }) {
  const span = x1 - x0;
  const maxTicks = Math.max(2, Math.floor(iw / MIN_TICK_GAP));
  const xTicks = [];
  if (span > 90 * 86400) {
    // Months, starting at the first 1st-of-the-month in range.
    const d = new Date(x0 * 1000);
    d.setDate(1);
    d.setHours(0, 0, 0, 0);
    d.setMonth(d.getMonth() + 1);
    const months = [];
    while (d.getTime() / 1000 <= x1) {
      months.push(d.getTime() / 1000);
      d.setMonth(d.getMonth() + 1);
    }
    const every = Math.ceil(months.length / maxTicks);
    months.filter((_, i) => i % every === 0).forEach((t) => xTicks.push([t,
      new Date(t * 1000).toLocaleDateString([], { month: 'short', year: '2-digit' })]));
  } else {
    const step = TIME_STEPS.find((s) => span / s <= maxTicks) || TIME_STEPS[TIME_STEPS.length - 1];
    const off = -new Date().getTimezoneOffset() * 60;
    for (let t = Math.ceil((x0 + off) / step) * step - off; t <= x1; t += step) {
      xTicks.push([t, step >= 86400
        ? new Date(t * 1000).toLocaleDateString([], { month: 'short', day: 'numeric' })
        : fmtClock(t, false)]);
    }
  }
  for (const [t, text] of xTicks) {
    const x = X(t);
    if (x < M.l + 16 || x > W - M.r - 16) continue;
    const label = svg('text', { class: 'tick', x, y: H - 6, 'text-anchor': 'middle' });
    label.textContent = text;
    root.append(label);
  }
}

// A statistic as a pie. Two kinds: "share" (parts of one total, e.g. read vs
// write) is a pie; "fill" (each series is its own percent of a capacity, e.g.
// CPU, memory, one disk) is one ring per series, filled to that percent.
function pieChart(container, opts) {
  const { fmt } = opts;
  container.replaceChildren();
  const have = opts.series.filter((s) => s.value != null && isFinite(s.value));
  const total = have.reduce((a, s) => a + Math.max(s.value, 0), 0);
  if (!have.length || (opts.mode === 'share' && total <= 0)) {
    container.append(h('div', { class: 'pie-empty', text: opts.empty || 'No data for this range yet' }));
    return;
  }

  const tip = $('#tooltip');
  const hideTip = () => { tip.hidden = true; };
  const showTip = (e, s, detail) => {
    tip.replaceChildren(
      h('div', { class: 'tt-time', text: opts.caption }),
      h('div', { class: `tt-row c${s.slot}` }, h('span', { class: 'key' }), h('b', { text: fmt(s.value) }),
        h('span', { text: detail ? `${s.label} · ${detail}` : s.label })));
    tip.hidden = false;
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let left = e.clientX + 14;
    if (left + tw > window.innerWidth - 8) left = e.clientX - tw - 14;
    tip.style.left = Math.max(8, left) + 'px';
    tip.style.top = Math.max(8, Math.min(e.clientY - th / 2, window.innerHeight - th - 8)) + 'px';
  };
  const hover = (el, s, detail) => {
    el.addEventListener('pointermove', (e) => showTip(e, s, detail));
    el.addEventListener('pointerleave', hideTip);
  };
  const clamp01 = (n) => Math.max(0, Math.min(1, n));

  if (opts.mode === 'share') {
    const legend = h('div', { class: 'legend' });
    for (const s of have) {
      legend.append(h('span', { class: `legend-item c${s.slot}` }, h('span', { class: 'key' }), s.label, ' ', h('b', { text: fmt(s.value) }),
        h('span', { class: 'muted', text: `${Math.round((100 * Math.max(s.value, 0)) / total)}%` })));
    }
    const S = 170, R = 80, C = S / 2;
    const root = svg('svg', {
      class: 'pie-svg', viewBox: `0 0 ${S} ${S}`, width: S, height: S, role: 'img',
      'aria-label': `${opts.title}. ${opts.caption}: ` + have.map((s) => `${s.label} ${fmt(s.value)}`).join(', '),
    });
    let a0 = -Math.PI / 2;
    for (const s of have) {
      const frac = Math.max(s.value, 0) / total;
      if (frac <= 0) continue;
      const a1 = a0 + frac * 2 * Math.PI;
      let el;
      if (frac > 0.9999) {
        el = svg('circle', { class: `slice c${s.slot}`, cx: C, cy: C, r: R });
      } else {
        const pt = (a) => `${(C + R * Math.cos(a)).toFixed(2)},${(C + R * Math.sin(a)).toFixed(2)}`;
        el = svg('path', { class: `slice c${s.slot}`, d: `M${C},${C} L${pt(a0)} A${R},${R} 0 ${frac > 0.5 ? 1 : 0} 1 ${pt(a1)} Z` });
      }
      root.append(el);
      hover(el, s, `${Math.round(frac * 1000) / 10}%`);
      if (frac >= 0.07) {
        const mid = (a0 + a1) / 2;
        const label = svg('text', {
          class: 'slice-label', x: C + R * 0.62 * Math.cos(mid), y: C + R * 0.62 * Math.sin(mid) + 4, 'text-anchor': 'middle',
        });
        label.textContent = `${Math.round(frac * 100)}%`;
        root.append(label);
      }
      a0 = a1;
    }
    container.append(legend, h('div', { class: 'pie-wrap' }, root), h('div', { class: 'pie-caption', text: opts.caption }));
    return;
  }

  // fill: one ring per series
  const S = 112, R = 44, C = S / 2, circ = 2 * Math.PI * R;
  const rings = h('div', { class: 'donuts' });
  for (const s of have) {
    const frac = clamp01((s.pct == null ? s.value : s.pct) / 100);
    const root = svg('svg', {
      class: 'pie-svg donut', viewBox: `0 0 ${S} ${S}`, width: S, height: S, role: 'img',
      'aria-label': `${s.label}: ${fmt(s.value)}${s.extra ? ` (${s.extra})` : ''}`,
    });
    const arc = svg('circle', {
      class: `ring c${s.slot}`, cx: C, cy: C, r: R, transform: `rotate(-90 ${C} ${C})`,
      'stroke-dasharray': `${(circ * frac).toFixed(2)} ${circ.toFixed(2)}`,
    });
    root.append(svg('circle', { class: 'ring-track', cx: C, cy: C, r: R }), arc);
    const val = svg('text', { class: 'ring-value', x: C, y: C + 5, 'text-anchor': 'middle' });
    val.textContent = fmt(s.value);
    root.append(val);
    const cell = h('div', { class: 'donut-cell' }, root,
      h('div', { class: `donut-label c${s.slot}`, title: s.label }, h('span', { class: 'key' }), s.label));
    hover(cell, s, s.extra);
    rings.append(cell);
  }
  container.append(rings, h('div', { class: 'pie-caption', text: opts.caption }));
}

function lineChart(container, opts) {
  const { series, x0, x1, fmt } = opts;
  container.replaceChildren();

  const W = Math.max(container.clientWidth, 280);
  const H = 190;
  const M = { l: 64, r: 12, t: 10, b: 24 };
  const iw = W - M.l - M.r;
  const ih = H - M.t - M.b;
  const X = (t) => M.l + ((t - x0) / (x1 - x0)) * iw;

  const visible = series.map((s) => ({ ...s, points: s.points.filter((p) => p.t >= x0 - 3600) }));
  const allTimes = [...new Set(visible.flatMap((s) => s.points.map((p) => p.t)))].sort((a, b) => a - b);
  const gap = Math.max(opts.minGap || 0, 3 * cadence(allTimes));
  const hasData = visible.some((s) => s.points.some((p) => p.t >= x0));
  const maxV = Math.max(0, ...visible.flatMap((s) => s.points.map((p) => p.v)));
  const ys = yScale(maxV, opts);
  const lo = ys.bottom || 0;
  const Y = (v) => M.t + ih - ((Math.max(Math.min(v, ys.top), lo) - lo) / (ys.top - lo)) * ih;

  // Legend doubles as the latest-value readout.
  const legend = h('div', { class: 'legend' });
  for (const s of visible) {
    const last = s.points.length ? s.points[s.points.length - 1].v : null;
    legend.append(h('span', { class: `legend-item c${s.slot}` },
      h('span', { class: 'key' }), s.label, ' ', h('b', { text: fmt(last) })));
  }
  container.append(legend);

  const root = svg('svg', {
    viewBox: `0 0 ${W} ${H}`, width: W, height: H, tabindex: 0, role: 'img',
    'aria-label': `${opts.title}. Latest: ` + visible.map((s) => `${s.label} ${fmt(s.points.length ? s.points[s.points.length - 1].v : null)}`).join(', '),
  });
  container.append(root);

  // grid + y axis
  for (const t of ys.ticks) {
    root.append(svg('line', { class: t === lo ? 'baseline' : 'grid', x1: M.l, x2: W - M.r, y1: Y(t), y2: Y(t) }));
    const label = svg('text', { class: 'tick', x: M.l - 8, y: Y(t) + 4, 'text-anchor': 'end' });
    label.textContent = ys.label(t);
    root.append(label);
  }

  timeAxis(root, { x0, x1, X, iw, W, M, H });

  if (!hasData) {
    const msg = svg('text', { class: 'empty-msg', x: M.l + iw / 2, y: M.t + ih / 2, 'text-anchor': 'middle' });
    msg.textContent = opts.empty && visible.length === 0 ? opts.empty : 'No data for this range yet';
    root.append(msg);
    return;
  }

  // clip so lines that start before x0 don't bleed over the axis
  const clipId = 'clip-' + Math.random().toString(36).slice(2);
  const clip = svg('clipPath', { id: clipId });
  clip.append(svg('rect', { x: M.l, y: 0, width: iw, height: H }));
  root.append(clip);

  for (const s of visible) {
    let d = '';
    const lone = [];
    s.points.forEach((p, i) => {
      const pt = X(p.t).toFixed(1) + ',' + Y(p.v).toFixed(1);
      const prev = s.points[i - 1], next = s.points[i + 1];
      if (prev && p.t - prev.t <= gap) d += 'L' + pt;
      else {
        d += 'M' + pt;
        // A sample with no neighbours has no line to sit on; mark it instead.
        // (The newest sample already gets the end dot.)
        if (next && next.t - p.t > gap && p.t >= x0) lone.push(p);
      }
    });
    root.append(svg('path', { class: `line c${s.slot}`, d, 'clip-path': `url(#${clipId})` }));
    for (const p of lone) root.append(svg('circle', { class: `dot c${s.slot}`, cx: X(p.t), cy: Y(p.v), r: 3 }));
    const last = s.points[s.points.length - 1];
    if (last && last.t >= x0) root.append(svg('circle', { class: `dot c${s.slot}`, cx: X(last.t), cy: Y(last.v), r: 4 }));
  }

  // the picked time (see openMoment)
  if (opts.pick != null && opts.pick >= x0 && opts.pick <= x1) {
    root.append(svg('line', { class: 'pick-line', x1: X(opts.pick), x2: X(opts.pick), y1: M.t, y2: M.t + ih }));
  }

  // hover layer: crosshair snaps to the nearest sample time
  const times = allTimes.filter((t) => t >= x0);
  const lookup = visible.map((s) => new Map(s.points.map((p) => [p.t, p])));
  const cross = svg('line', { class: 'crosshair', y1: M.t, y2: M.t + ih, visibility: 'hidden' });
  const dots = visible.map((s) => svg('circle', { class: `dot c${s.slot}`, r: 4, visibility: 'hidden' }));
  const hit = svg('rect', { x: M.l, y: M.t, width: iw, height: ih, fill: 'transparent', class: opts.onPick ? 'hit' : null });
  root.append(cross, ...dots, hit);

  const tip = $('#tooltip');
  let idx = -1;

  function show(i, clientX, clientY) {
    idx = Math.max(0, Math.min(times.length - 1, i));
    const t = times[idx];
    const x = X(t);
    cross.setAttribute('x1', x);
    cross.setAttribute('x2', x);
    cross.setAttribute('visibility', 'visible');
    const rows = [];
    visible.forEach((s, si) => {
      const p = lookup[si].get(t);
      if (p) {
        dots[si].setAttribute('cx', x);
        dots[si].setAttribute('cy', Y(p.v));
        dots[si].setAttribute('visibility', 'visible');
      } else {
        dots[si].setAttribute('visibility', 'hidden');
      }
      rows.push(h('div', { class: `tt-row c${s.slot}` },
        h('span', { class: 'key' }),
        h('b', { text: p ? fmt(p.v) : '—' }),
        h('span', { text: p && p.extra ? `${s.label} · ${p.extra}` : s.label })));
    });
    tip.replaceChildren(h('div', { class: 'tt-time', text: opts.tipTime ? opts.tipTime(t) : fmtClock(t, false) }), ...rows,
      ...(opts.onPick ? [h('div', { class: 'tt-hint', text: 'Click to see what was running' })] : []));
    tip.hidden = false;
    const rect = root.getBoundingClientRect();
    if (clientX == null) {
      clientX = rect.left + (x / W) * rect.width;
      clientY = rect.top + M.t;
    }
    const tw = tip.offsetWidth, th = tip.offsetHeight;
    let left = clientX + 14;
    if (left + tw > window.innerWidth - 8) left = clientX - tw - 14;
    tip.style.left = Math.max(8, left) + 'px';
    tip.style.top = Math.max(8, Math.min(clientY - th / 2, window.innerHeight - th - 8)) + 'px';
  }
  function hide() {
    idx = -1;
    tip.hidden = true;
    cross.setAttribute('visibility', 'hidden');
    dots.forEach((d) => d.setAttribute('visibility', 'hidden'));
  }
  function nearest(t) {
    let lo = 0, hi = times.length - 1;
    while (lo < hi) {
      const mid = (lo + hi) >> 1;
      if (times[mid] < t) lo = mid + 1; else hi = mid;
    }
    return lo > 0 && t - times[lo - 1] < times[lo] - t ? lo - 1 : lo;
  }

  // Pointer x in chart units, kept inside the plot area; and its time.
  const chartX = (e) => {
    const rect = root.getBoundingClientRect();
    return Math.max(M.l, Math.min(M.l + iw, ((e.clientX - rect.left) / rect.width) * W));
  };
  const timeAt = (x) => x0 + ((x - M.l) / iw) * (x1 - x0);

  // Drag across the chart to zoom into that span; a plain click picks a point.
  const brush = svg('rect', { class: 'brush', y: M.t, height: ih, visibility: 'hidden' });
  root.insertBefore(brush, hit);
  let dragFrom = null, dragging = false;
  hit.addEventListener('pointerdown', (e) => {
    if (e.button !== 0) return;
    dragFrom = chartX(e);
    dragging = false;
    hit.setPointerCapture(e.pointerId);
  });
  hit.addEventListener('pointermove', (e) => {
    if (dragFrom != null && opts.onZoom) {
      const x = chartX(e);
      if (!dragging && Math.abs(x - dragFrom) < 5) return;
      dragging = true;
      hide();
      brush.setAttribute('x', Math.min(dragFrom, x));
      brush.setAttribute('width', Math.abs(x - dragFrom));
      brush.setAttribute('visibility', 'visible');
      return;
    }
    show(nearest(timeAt(chartX(e))), e.clientX, e.clientY);
  });
  hit.addEventListener('pointerup', (e) => {
    if (dragFrom == null) return;
    const from = dragFrom, x = chartX(e);
    dragFrom = null;
    brush.setAttribute('visibility', 'hidden');
    hide();
    if (dragging && opts.onZoom) {
      dragging = false;
      opts.onZoom(timeAt(from), timeAt(x));
    } else if (opts.onPick && times.length) {
      opts.onPick(times[nearest(timeAt(x))]);
    }
  });
  hit.addEventListener('pointercancel', () => { dragFrom = null; dragging = false; brush.setAttribute('visibility', 'hidden'); });
  hit.addEventListener('pointerleave', () => { if (dragFrom == null) hide(); });
  root.addEventListener('focus', () => show(times.length - 1));
  root.addEventListener('blur', hide);
  root.addEventListener('keydown', (e) => {
    if (e.key === 'ArrowLeft' || e.key === 'ArrowRight') {
      e.preventDefault();
      show((idx < 0 ? times.length - 1 : idx) + (e.key === 'ArrowLeft' ? -1 : 1));
    } else if (e.key === 'Enter' && idx >= 0 && opts.onPick) {
      e.preventDefault();
      opts.onPick(times[idx]);
    } else if (e.key === 'Escape') {
      hide();
    }
  });
}

// -- prune dialog ------------------------------------------------------------

function setupPrune() {
  const dialog = $('#prune-dialog');
  const ages = $('#prune-ages');
  const hostSel = $('#prune-host');
  const preview = $('#prune-preview');
  const go = $('#prune-go');
  const phoneRow = $('#prune-phone-row');
  const phoneBox = $('#prune-phone');
  let days = null;
  let seq = 0;
  let busy = false;
  const label = () => (state.meta.prune_options.find((o) => o.days === days) || {}).label;
  const fmtDate = (t) => new Date(t * 1000).toLocaleDateString([], { year: 'numeric', month: 'short', day: 'numeric' });

  async function refresh() {
    const n = ++seq;
    const host = hostSel.value;
    ages.querySelectorAll('button').forEach((b) => b.setAttribute('aria-checked', String(Number(b.dataset.days) === days)));
    go.disabled = true;
    go.textContent = `Delete history older than ${label()}`;
    preview.textContent = 'Checking…';
    try {
      const p = await api(`/api/prune?days=${days}` + (host ? `&host=${encodeURIComponent(host)}` : ''));
      if (n !== seq) return;
      // GPS tracks, battery and signal readings are never rolled up, so a prune
      // is the only thing that can lose them: it leaves them alone unless asked.
      const ph = p.phone || { rows: 0, bytes: 0 };
      phoneRow.hidden = !ph.rows;
      $('#prune-phone-size').textContent = ph.rows
        ? `(${fmtNum(ph.rows)} readings, about ${fmtBytes(ph.bytes)}` + (ph.oldest ? `, from ${fmtDate(ph.oldest)})` : ')')
        : '';
      if (!p.rows && !ph.rows) {
        preview.textContent = `Nothing ${host ? `for ${host} ` : ''}is older than ${label()} (before ${fmtDate(p.cutoff)}).`;
        return;
      }
      const who = host || (p.hosts.length === 1 ? p.hosts[0] : `${p.hosts.length} hosts`);
      const n2 = p.rows + (phoneBox.checked ? ph.rows : 0);
      preview.replaceChildren('This permanently deletes ', h('strong', { text: `${fmtNum(n2)} data points` }),
        ` for ${who}, from ${fmtDate(p.oldest || ph.oldest)} up to ${fmtDate(p.cutoff)}. It can't be undone.`,
        ...(ph.rows && !phoneBox.checked
          ? [' ', h('span', { class: 'muted', text: `${fmtNum(ph.rows)} GPS, battery and signal readings are kept.` })]
          : []));
      go.disabled = busy || !n2;
    } catch (e) {
      if (n === seq) preview.textContent = `Couldn't check: ${e.message}`;
    }
  }

  async function open() {
    if (!state.meta) state.meta = await api('/api/meta');
    if (!ages.childElementCount) {
      ages.replaceChildren(...state.meta.prune_options.map((o) => h('button', {
        type: 'button', role: 'radio', 'data-days': o.days, text: o.label,
        onclick: () => { days = o.days; refresh(); },
      })));
    }
    const current = hostSel.value;
    const names = (state.hosts || []).map((x) => x.name).sort(byName);
    hostSel.replaceChildren(h('option', { value: '', text: 'All hosts' }), ...names.map((n) => h('option', { value: n, text: n })));
    hostSel.value = names.includes(current) ? current : '';
    if (days == null) days = 365;
    phoneBox.checked = false;   // off by default, every time
    dialog.showModal();
    refresh();
  }

  hostSel.addEventListener('change', refresh);
  phoneBox.addEventListener('change', refresh);
  go.addEventListener('click', async () => {
    const host = hostSel.value;
    if (!confirm(`Delete all history older than ${label()} for ${host || 'all hosts'}?`
      + (phoneBox.checked ? ' GPS tracks, battery and signal readings go too.' : '')
      + " This can't be undone.")) return;
    busy = true;
    go.disabled = true;
    preview.textContent = 'Deleting…';
    try {
      const r = await apiPost('/api/prune', { days, host: host || null, phone: phoneBox.checked });
      preview.textContent = r.rows
        ? `Deleted ${fmtNum(r.rows)} data points`
          + (r.phone_rows ? ` (${fmtNum(r.phone_rows)} GPS, battery and signal readings)` : '')
          + (r.freed ? ` and freed ${fmtBytes(r.freed)}.` : '.')
        : 'Nothing to delete.';
      route(); // re-fetch whatever page is open behind the dialog
    } catch (e) {
      preview.textContent = `Couldn't prune: ${e.message}`;
    } finally {
      busy = false;
    }
  });
  $('#prune-btn').addEventListener('click', open);
  dialog.querySelectorAll('[data-action="close"]').forEach((b) => b.addEventListener('click', () => dialog.close()));
  dialog.addEventListener('click', (e) => { if (e.target === dialog) dialog.close(); });
}

// -- add host dialog ---------------------------------------------------------

function setupDialog() {
  const dialog = $('#add-dialog');
  const origin = location.origin;
  let token = '';

  const quote = (s) => `'${String(s).replace(/'/g, `'\\''`)}'`;
  const psQuote = (s) => `'${String(s).replace(/'/g, "''")}'`; // PowerShell single quotes
  const yamlName = (s) => (/^[A-Za-z0-9._-]+$/.test(s) ? s : JSON.stringify(s));

  function update() {
    const docker = $('#add-docker').checked ? ' --docker' : '';
    $('#docker-warning').hidden = !docker;
    const joinKey = state.meta && state.meta.join_key;
    $('#join-flow').hidden = !joinKey;
    $('#token-flow').hidden = !!joinKey;
    const installer = `curl -fsSL ${origin}/api/agent/install.sh | sudo sh -s -- --url ${quote(origin)}`;
    if (joinKey) {
      const name = $('#agent-name').value.trim();
      $('#agent-install').textContent =
        `${installer} --join ${quote(joinKey)}${name ? ' --name ' + quote(name) : ''}${docker}`;
    }
    if (joinKey) {
      const tName = $('#termux-name').value.trim();
      $('#termux-install').textContent =
        `curl -fsSL ${origin}/api/agent/install-termux.sh | sh -s -- --url ${quote(origin)}`
        + ` --join ${quote(joinKey)}${tName ? ' --name ' + quote(tName) : ''}`;
    } else {
      $('#termux-install').textContent =
        `curl -fsSL ${origin}/api/agent/install-termux.sh | sh -s -- --url ${quote(origin)} --token ${token}`;
    }
    const gpu = $('#add-gpu').checked ? ' -Gpu' : '';
    const winInstaller = `& ([scriptblock]::Create((irm ${psQuote(origin + '/api/agent/install.ps1')}))) -Url ${psQuote(origin)}`;
    if (joinKey) {
      const name = $('#agent-name').value.trim();
      $('#agent-install-win').textContent = `${winInstaller} -Join ${psQuote(joinKey)}${name ? ' -Name ' + psQuote(name) : ''}${gpu}`;
    }
    $('#agent-install-win-token').textContent = `${winInstaller} -Token ${token}${gpu}`;
    const aName = $('#agent-name-cfg').value.trim() || 'my-server';
    $('#agent-config').textContent =
      `hosts:\n  - name: ${yamlName(aName)}\n    mode: agent\n    token: ${token}`;
    $('#agent-install-token').textContent = `${installer} --token ${token}${docker}`;

    const sName = $('#ssh-name').value.trim() || 'my-server';
    const addr = $('#ssh-address').value.trim() || '192.168.1.10';
    const key = state.meta ? state.meta.ssh_public_key : '<loading…>';
    $('#ssh-setup').textContent =
      `curl -fsSL ${origin}/api/agent/install.sh | sudo sh -s -- --url ${quote(origin)} --ssh-key ${quote(key)}${docker}`;
    $('#ssh-config').textContent =
      `hosts:\n  - name: ${yamlName(sName)}\n    mode: ssh\n    address: ${yamlName(addr)}\n    user: serverstats`;
  }

  function open() {
    const bytes = new Uint8Array(32);
    crypto.getRandomValues(bytes);
    token = [...bytes].map((b) => b.toString(16).padStart(2, '0')).join('');
    update();
    dialog.showModal();
  }

  $('#add-host-btn').addEventListener('click', open);
  document.addEventListener('click', (e) => {
    if (e.target.closest('[data-action="add-host"]')) open();
    if (e.target.closest('[data-action="reload"]')) location.reload();
  });
  dialog.querySelector('[data-action="close"]').addEventListener('click', () => dialog.close());
  dialog.addEventListener('click', (e) => { if (e.target === dialog) dialog.close(); });
  ['#agent-name', '#agent-name-cfg', '#termux-name', '#ssh-name', '#ssh-address', '#add-docker', '#add-gpu']
    .forEach((id) => $(id).addEventListener('input', update));
  $('#rotate-join').addEventListener('click', async () => {
    if (!confirm('Make a new join key? The current one stops working for new hosts; hosts that already joined are unaffected.')) return;
    try {
      const r = await apiPost('/api/join-key/rotate');
      state.meta.join_key = r.join_key;
      update();
    } catch (e) {
      alert(`Couldn't make a new join key: ${e.message}`);
    }
  });

  dialog.querySelectorAll('[role="tab"]').forEach((tab) => tab.addEventListener('click', () => {
    dialog.querySelectorAll('[role="tab"]').forEach((t) => t.setAttribute('aria-selected', String(t === tab)));
    dialog.querySelectorAll('[data-panel]').forEach((p) => { p.hidden = p.dataset.panel !== tab.dataset.tab; });
    // Docker is Linux and the GPU option is Windows: neither applies to a phone.
    dialog.querySelectorAll('.dialog-docker').forEach((l) => { l.hidden = tab.dataset.tab === 'android'; });
    if (tab.dataset.tab === 'android') $('#docker-warning').hidden = true;
  }));

  dialog.querySelectorAll('pre.code').forEach((pre) => pre.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(pre.textContent);
      pre.classList.add('copied');
      setTimeout(() => pre.classList.remove('copied'), 1200);
    } catch {
      getSelection().selectAllChildren(pre);
    }
  }));
}

// -- boot --------------------------------------------------------------------

function route() {
  clearTimers();
  state.redraw = null;
  $('#tooltip').hidden = true;
  const m = location.hash.match(/^#\/host\/(.+)$/);
  if (m) renderDetail(decodeURIComponent(m[1]));
  else renderOverview();
  window.scrollTo(0, 0);
}

async function boot() {
  setupDialog();
  setupPrune();
  window.addEventListener('hashchange', route);
  let resizeTimer;
  window.addEventListener('resize', () => {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => state.redraw && state.redraw(), 150);
  });
  // A chart tooltip is placed where the pointer was; scrolling leaves it behind.
  window.addEventListener('scroll', () => { $('#tooltip').hidden = true; }, { passive: true });
  // Polling pauses while the tab is hidden; catch up as soon as it's visible.
  document.addEventListener('visibilitychange', () => { if (!document.hidden) state.ticks.forEach((t) => t()); });
  // Before the first view is drawn: it decides the signed-in name, how long a
  // host may be quiet, and whether the GPS map has tiles behind it.
  try {
    state.meta = await api('/api/meta');
    if (state.meta.user) {
      const user = $('#user');
      user.textContent = state.meta.user;
      user.hidden = false;
    }
  } catch (e) { console.warn(e); }
  route();
}

boot();
