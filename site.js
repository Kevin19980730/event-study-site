/* Event Study — static-site runtime.
 *
 * The website is the local app's own two pages (templates/index.html and
 * rotate.html, copied by export_site.py) running without a server. This file
 * loads before the page script and:
 *   1. asks for the password, decrypts data.bin (AES-256-GCM, key from PBKDF2),
 *      and inflates the price history in the browser;
 *   2. answers the pages' /api/* fetches locally with a line-for-line port of
 *      engine.py -- same conventions: trading-day row offsets, 253-session 52W
 *      window, 7-day snap tolerance, numpy NaN semantics, deterministic placebo.
 * Nothing is sent anywhere; the data never leaves the browser decrypted.
 */
(function () {
'use strict';

/* ------------------------------------------------------------------ gate */
const KEY_STORE = 'eventstudy.key';
let resolveReady, rejectReady;
const READY = new Promise((res, rej) => { resolveReady = res; rejectReady = rej; });
let DATA = null;

const b64 = buf => btoa(String.fromCharCode(...new Uint8Array(buf)));
const unb64 = s => Uint8Array.from(atob(s), c => c.charCodeAt(0));

async function loadBlob() {
  const r = await fetch('data.bin', {cache: 'no-cache'});
  if (!r.ok) throw new Error('data.bin: HTTP ' + r.status);
  const buf = new Uint8Array(await r.arrayBuffer());
  const magic = String.fromCharCode(...buf.slice(0, 4));
  if (magic === 'ESD0') return {open: true, gz: buf.slice(4)};   // published without a password
  if (magic !== 'ESD1') throw new Error('unexpected data format');
  const dv = new DataView(buf.buffer);
  return {salt: buf.slice(4, 20), iv: buf.slice(20, 32), iter: dv.getUint32(32), ct: buf.slice(36)};
}

async function deriveKey(password, salt, iter) {
  const base = await crypto.subtle.importKey('raw', new TextEncoder().encode(password),
                                             'PBKDF2', false, ['deriveBits']);
  return crypto.subtle.deriveBits({name: 'PBKDF2', hash: 'SHA-256', salt, iterations: iter}, base, 256);
}

async function inflate(bytes) {
  const text = await new Response(new Blob([bytes]).stream()
    .pipeThrough(new DecompressionStream('gzip'))).text();
  return JSON.parse(text);
}

/* valuation.bin (Valuation page only): same envelope as data.bin, fetched on first use.
   An encrypted build reuses the key the gate already derived. */
let RAWKEY = null;
const SIDE = {};                       // valuation.bin, internals.bin (Internals page only)
async function loadSide(file) {
  if (SIDE[file]) return SIDE[file];
  const r = await realFetch(file, {cache: 'no-cache'});
  if (!r.ok) return {error: file + ': HTTP ' + r.status};
  const buf = new Uint8Array(await r.arrayBuffer());
  const magic = String.fromCharCode(...buf.slice(0, 4));
  if (magic === 'ESD0') return SIDE[file] = await inflate(buf.slice(4));
  if (magic !== 'ESD1' || !RAWKEY) return {error: file + ' is locked'};
  const dv = new DataView(buf.buffer);
  return SIDE[file] = await openWith(RAWKEY, {iv: buf.slice(20, 32), ct: buf.slice(36), iter: dv.getUint32(32)});
}
const loadValuation = () => loadSide('valuation.bin');

async function openWith(rawKey, blob) {
  RAWKEY = rawKey;
  const key = await crypto.subtle.importKey('raw', rawKey, 'AES-GCM', false, ['decrypt']);
  const plain = await crypto.subtle.decrypt({name: 'AES-GCM', iv: blob.iv}, key, blob.ct);
  return inflate(plain);
}

function gateUI() {
  const wrap = document.createElement('div');
  wrap.id = 'gate';
  wrap.innerHTML = `
    <style>
      #gate{position:fixed;inset:0;z-index:9999;display:flex;align-items:center;justify-content:center;
        background:var(--surface-0,#000);color:var(--text-primary,#e8e6e0);
        font:14px ui-monospace,"Cascadia Mono",Consolas,monospace}
      #gate form{background:var(--surface-1,#0a0a0a);border:1px solid var(--border,#2a2a24);border-radius:4px;
        padding:26px 28px;width:min(360px,90vw);box-shadow:0 10px 40px rgba(0,0,0,.6)}
      #gate h2{margin:0 0 6px;font-size:15px;letter-spacing:.12em;text-transform:uppercase;
        color:var(--accent,#ffae00)}
      #gate p{margin:0 0 16px;color:var(--text-muted,#777);font-size:13px;line-height:1.45}
      #gate input[type=password]{width:100%;box-sizing:border-box;padding:9px 11px;font-size:15px;
        border:1px solid var(--border-strong,#3d3d33);border-radius:3px;margin-bottom:10px;
        background:var(--surface-2,#141412);color:var(--text-primary,#e8e6e0)}
      #gate label{display:flex;gap:6px;align-items:center;font-size:12px;color:var(--text-muted,#777)}
      #gate button{margin-top:14px;width:100%;padding:9px;font-size:14px;font-weight:600;border-radius:6px;
        border:0;background:var(--accent-solid,#ffae00);color:var(--accent-ink,#0a0a0a);cursor:pointer}
      #gate .err{color:var(--neg,#f2555a);font-size:12px;min-height:16px;margin-top:8px}
    </style>
    <form autocomplete="on">
      <h2>Event Study</h2>
      <p>This site's data is encrypted. Enter the password to unlock it — it is
         decrypted in your browser and never sent anywhere.</p>
      <input type="text" name="username" value="event-study" autocomplete="username" hidden>
      <input type="password" id="gate-pw" autocomplete="current-password" placeholder="Password" required autofocus>
      <label><input type="checkbox" id="gate-remember"> Remember on this device</label>
      <button type="submit" id="gate-go">Unlock</button>
      <div class="err" id="gate-err"></div>
    </form>`;
  return wrap;
}

async function unlock() {
  let blob;
  try { blob = await loadBlob(); }
  catch (e) { rejectReady(e); return; }

  if (blob.open) {                       // no password on this build
    try { DATA = await inflate(blob.gz); await addFF(); prepare(); resolveReady(); }
    catch (e) { rejectReady(e); }
    return;
  }

  for (const store of [sessionStorage, localStorage]) {          // remembered key
    const k = store.getItem(KEY_STORE);
    if (!k) continue;
    try { DATA = await openWith(unb64(k), blob); await addFF(); prepare(); resolveReady(); return; }
    catch (e) { store.removeItem(KEY_STORE); }
  }

  const ui = gateUI();
  document.body.appendChild(ui);
  const form = ui.querySelector('form'), err = ui.querySelector('#gate-err'), go = ui.querySelector('#gate-go');
  form.onsubmit = async ev => {
    ev.preventDefault();
    go.disabled = true; go.textContent = 'Unlocking…'; err.textContent = '';
    try {
      const raw = await deriveKey(ui.querySelector('#gate-pw').value, blob.salt, blob.iter);
      DATA = await openWith(raw, blob);
      sessionStorage.setItem(KEY_STORE, b64(raw));
      if (ui.querySelector('#gate-remember').checked) localStorage.setItem(KEY_STORE, b64(raw));
      await addFF();
      prepare();
      ui.remove();
      resolveReady();
    } catch (e) {
      err.textContent = 'Wrong password.';
      go.disabled = false; go.textContent = 'Unlock';
    }
  };
}

/* Ken French industries ship separately in ff.bin (public data, never encrypted) as
   integer basis-point daily returns; prepare() compounds them into levels.
   The fetch starts at load so it runs alongside data.bin. */
const FF_FETCH = fetch('ff.bin').then(r => r.ok ? r.arrayBuffer() : null).catch(() => null);
async function addFF() {
  const ab = await FF_FETCH;
  if (!ab) return;                        // older build without ff.bin
  const buf = new Uint8Array(ab);
  if (String.fromCharCode(...buf.slice(0, 4)) !== 'ESD0') return;
  Object.assign(DATA.prices, await inflate(buf.slice(4)));
}

/* ------------------------------------------------------------ data model */
const PX = {};           // sid -> {d: Int32Array (days since epoch), v: Float64Array, p0}
function prepare() {
  for (const [sid, s] of Object.entries(DATA.prices)) {
    const n = s.dd.length, d = new Int32Array(n), v = new Float64Array(n);
    let day = s.d0;
    if (s.bp) {                           // Ken French: compound bp returns, as famafrench.levels
      let cum = 1;
      for (let i = 0; i < n; i++) {
        day += s.dd[i]; cum *= 1 + s.bp[i] / 1e4;
        d[i] = day; v[i] = 100 * cum;
      }
      PX[sid] = {d, v, p0: -1};
      continue;
    }
    const sc = Math.pow(10, s.dec);
    let iv = 0;
    for (let i = 0; i < n; i++) {
      day += s.dd[i]; iv += s.vd[i];
      d[i] = day; v[i] = iv / sc;
    }
    PX[sid] = {d, v, p0: s.p0};
  }
}
const EMPTY = {d: new Int32Array(0), v: new Float64Array(0), p0: -1};

/* breadth internals (engine.load_breadth): DATA.breadth[universe][metric] = {d0, dd, v}
   with v = round(% x 100), as published to 2 dp; the condition's series is "br:<universe>" */
const BX = {};
function breadthSeries(u, metric) {
  const key = u + '|' + metric;
  if (BX[key]) return BX[key];
  const s = DATA.breadth?.[u]?.[metric];
  if (!s) return EMPTY;
  const n = s.dd.length, d = new Int32Array(n), v = new Float64Array(n);
  let day = s.d0;
  for (let i = 0; i < n; i++) { day += s.dd[i]; d[i] = day; v[i] = s.v[i] / 100; }
  return (BX[key] = {d, v, p0: -1});
}
const isBreadth = metric => metric.startsWith('br_');
const breadthUniverse = sid => typeof sid === 'string' && sid.startsWith('br:') ? sid.slice(3) : null;
/* the series a condition tests and its calendar -- engine.condition_series */
function condSeries(c) {
  if (isBreadth(c.metric)) { const b = breadthSeries(breadthUniverse(c.series) || '', c.metric); return {d: b.d, m: b.v}; }
  const s = series(c.series);
  return {d: s.d, m: s.v.length ? metricSeries(c.series, c.metric) : new Float64Array(0)};
}
const BREADTH_INDEX = {SPX: 'ac:s_p500', NDX: 'ac:nasdaq_100', RTY: 'ac:russell_2000',
  SPR: 'bm:s_p_1500_composite', S5COND: 'sec:consumer_discretionary', S5CONS: 'sec:consumer_staples',
  S5ENRS: 'sec:energy', S5FINL: 'sec:financials', S5HLTH: 'sec:health_care', S5INDU: 'sec:industrials',
  S5INFT: 'sec:information_technology', S5MATR: 'sec:materials', S5RLST: 'sec:real_estate',
  S5TELS: 'sec:communication_services', S5UTIL: 'sec:utilities'};
function defaultMeasure(conds) {            // engine.default_measure
  for (const c of conds) if (!breadthUniverse(c.series)) return c.series;
  return BREADTH_INDEX[breadthUniverse(conds[0].series)] || 'ac:s_p500';
}
const BREADTH_OFFSETS = [['−3M', -63], ['−1M', -21], ['−1W', -5], ['Event', 0],
  ['+1W', 5], ['+1M', 21], ['+3M', 63], ['+6M', 126], ['+12M', 252]];
/* engine.breadth_around: offsets on the MEASURE series' calendar (the return columns'
   sessions), breadth read as of each date -- last breadth day on/before it, within 3 days */
const BREADTH_ASOF_DAYS = 3;
function breadthAround(days, u, metric, measure) {
  const b = breadthSeries(u, metric);
  if (!b.v.length) return null;
  const ms = measure ? series(measure) : null;
  const cal = ms && ms.d.length ? ms.d : b.d;
  const asof = day => {
    const k = upperBound(b.d, day) - 1;
    return k < 0 || day - b.d[k] > BREADTH_ASOF_DAYS ? null : b.v[k];
  };
  const rows = [];
  for (const day of days) {
    const pos = lowerBound(cal, day);
    if (pos >= cal.length || cal[pos] - day > 7) continue;
    const values = BREADTH_OFFSETS.map(([, k]) => pos + k >= 0 && pos + k < cal.length ? asof(cal[pos + k]) : null);
    if (values[3] === null) continue;              // no breadth on the event itself
    rows.push({date: iso(day), values});
  }
  const ev = 3, mean = xs => xs.reduce((a, x) => a + x, 0) / xs.length;
  const stats = {avg: [], median: [], chg: [], n: []};
  BREADTH_OFFSETS.forEach((_, j) => {
    const xs = rows.map(r => r.values[j]).filter(x => x !== null);
    stats.avg.push(xs.length ? mean(xs) : null);
    stats.median.push(xs.length ? median([...xs].sort((a, c) => a - c)) : null);
    const ch = rows.filter(r => r.values[j] !== null && r.values[ev] !== null).map(r => r.values[j] - r.values[ev]);
    stats.chg.push(ch.length ? mean(ch) : null);
    stats.n.push(xs.length);
  });
  const all = Array.from(b.v);
  return {universe: u, metric, label: DATA.metricLabels[metric] || metric,
          offsets: BREADTH_OFFSETS.map(([l]) => l), events: rows, stats,
          hist_avg: mean(all), hist_median: median([...all].sort((a, c) => a - c)),
          first: iso(b.d[0]), last: iso(b.d[b.d.length - 1])};
}
const series = sid => PX[sid] || EMPTY;

const DAY = 86400000;
const toDay = iso => Math.round(Date.UTC(+iso.slice(0, 4), +iso.slice(5, 7) - 1, +iso.slice(8, 10)) / DAY);
const iso = day => new Date(day * DAY).toISOString().slice(0, 10);
const yearOf = day => new Date(day * DAY).getUTCFullYear();

function lowerBound(arr, x) {                 // numpy searchsorted(side='left')
  let lo = 0, hi = arr.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] < x) lo = mid + 1; else hi = mid; }
  return lo;
}
function upperBound(arr, x) {                 // searchsorted(side='right')
  let lo = 0, hi = arr.length;
  while (lo < hi) { const mid = (lo + hi) >> 1; if (arr[mid] <= x) lo = mid + 1; else hi = mid; }
  return lo;
}

/* --------------------------------------------------------------- metrics */
const FWD = [['1D', 1], ['1W', 5], ['2W', 10], ['1M', 21], ['3M', 63], ['6M', 126], ['12M', 252], ['18M', 378]];
const PAST = [['18M', 378], ['12M', 252], ['6M', 126], ['3M', 63], ['1M', 21], ['2W', 10], ['1W', 5], ['1D', 1]];
const WIN_52W = 253;
const RET_DAYS = {ret_1d: 1, ret_1w: 5, ret_2w: 10, ret_1m: 21, ret_3m: 63, ret_6m: 126, ret_12m: 252, ret_18m: 378};
const STATE_COLS = new Set(['52W high']);
const RETURN_COLS = ['52W high', 'YTD', ...PAST.map(([l]) => 'Last ' + l), ...FWD.map(([l]) => 'Next ' + l)];
const FWD_COLS = FWD.filter(([l]) => l !== '1D').map(([l]) => 'Next ' + l);   // rotation starts at 1W
const COL_DAYS = Object.fromEntries([['52W high', WIN_52W], ['YTD', 252],
  ...PAST.map(([l, n]) => ['Last ' + l, n]), ...FWD.map(([l, n]) => ['Next ' + l, n])]);
const SNAP_TOLERANCE = 7;

function rollingExtreme(v, win, isMax) {     // rolling(win, min_periods=1).max()/min()
  const n = v.length, out = new Float64Array(n), dq = new Int32Array(n);
  let head = 0, tail = 0;
  for (let i = 0; i < n; i++) {
    while (tail > head && (isMax ? v[dq[tail - 1]] <= v[i] : v[dq[tail - 1]] >= v[i])) tail--;
    dq[tail++] = i;
    if (dq[head] <= i - win) head++;
    out[i] = v[dq[head]];
  }
  return out;
}
function rollingMean(v, win) {               // rolling(win, min_periods=win).mean()
  const n = v.length, out = new Float64Array(n).fill(NaN);
  let sum = 0;
  for (let i = 0; i < n; i++) {
    sum += v[i];
    if (i >= win) sum -= v[i - win];
    if (i >= win - 1) out[i] = sum / win;
  }
  return out;
}
function ytdReturn(s) {
  const lastByYear = new Map();
  for (let i = 0; i < s.d.length; i++) lastByYear.set(yearOf(s.d[i]), s.v[i]);
  const out = new Float64Array(s.v.length);
  for (let i = 0; i < s.v.length; i++) {
    const base = lastByYear.get(yearOf(s.d[i]) - 1);
    out[i] = base === undefined ? NaN : s.v[i] / base - 1;
  }
  return out;
}
/* sessions from each even year's US election day (Tuesday after the first Monday of
   November): 0 = that session, -1 / +1 = the closes either side; as engine.election_offset */
const ELECTION_SPAN = 10;
function electionOffset(d) {
  const n = d.length, out = new Float64Array(n).fill(NaN);
  if (!n) return out;
  const y0 = yearOf(d[0]), y1 = yearOf(d[n - 1]);
  for (let y = y0 - (y0 % 2); y <= y1; y += 2) {
    const nov1 = Date.UTC(y, 10, 1) / DAY, wd = (new Date(nov1 * DAY).getUTCDay() + 6) % 7;
    const e = nov1 + ((7 - wd) % 7) + 1;
    const pos = lowerBound(d, e);
    if (pos === 0) continue;
    const open = pos < n && d[pos] === e;
    for (let i = Math.max(pos - ELECTION_SPAN, 0); i < Math.min(pos + ELECTION_SPAN + 1, n); i++) {
      const o = i - pos + (open || i < pos ? 0 : 1);
      if (Math.abs(o) <= ELECTION_SPAN) out[i] = o;
    }
  }
  return out;
}
/* chambers that changed party control at each midterm; bit set as engine.midterm_flip_code
   (1 to R, 2 to D, 4 both chambers, 8 no flip, 16 House, 32 Senate, 64 any flip) */
const MIDTERM_CONTROL = {
  1930: {house: 'D'}, 1934: {}, 1938: {}, 1942: {}, 1946: {house: 'R', senate: 'R'}, 1950: {},
  1954: {house: 'D', senate: 'D'}, 1958: {}, 1962: {}, 1966: {}, 1970: {}, 1974: {}, 1978: {},
  1982: {}, 1986: {senate: 'D'}, 1990: {}, 1994: {house: 'R', senate: 'R'}, 1998: {},
  2002: {senate: 'R'}, 2006: {house: 'D', senate: 'D'}, 2010: {house: 'R'}, 2014: {senate: 'R'},
  2018: {house: 'D'}, 2022: {house: 'R'}, 2026: {house: 'D', senate: 'D'},
};
function midtermFlipCode(y) {
  const ch = MIDTERM_CONTROL[y];
  if (ch === undefined) return NaN;
  const ks = Object.keys(ch), vs = Object.values(ch);
  if (!ks.length) return 8;
  return 64 | (ch.house ? 16 : 0) | (ch.senate ? 32 : 0) | (ks.length === 2 ? 4 : 0)
       | (vs.includes('R') ? 1 : 0) | (vs.includes('D') ? 2 : 0);
}
/* Fed funds cycle peaks (last hike) -- as engine.FED_PEAKS */
const FED_PEAKS = ['1984-08-09', '1987-09-04', '1989-02-24', '1995-02-01', '1997-03-25', '2000-05-16',
                   '2006-06-29', '2018-12-20', '2023-07-27'];
/* first cut after each peak -- as engine.FED_CUTS */
const FED_CUTS = ['1984-09-20', '1987-10-20', '1989-06-06', '1995-07-06', '1998-09-29',
                  '2001-01-03', '2007-09-18', '2019-08-01', '2024-09-19'];
const EVENT_SPAN = 10;
/* sessions from each date: as engine.date_offset */
function dateOffset(d, dates) {
  const n = d.length, out = new Float64Array(n).fill(NaN);
  if (!n) return out;
  for (const ds of dates) {
    const e = Date.parse(ds + 'T00:00:00Z') / DAY;
    const pos = lowerBound(d, e);
    if (pos === 0 || (pos === n && e > d[n - 1] + 7)) continue;
    const open = pos < n && d[pos] === e;
    for (let i = Math.max(pos - EVENT_SPAN, 0); i < Math.min(pos + EVENT_SPAN + 1, n); i++) {
      const o = i - pos + (open || i < pos ? 0 : 1);
      if (Math.abs(o) <= EVENT_SPAN) out[i] = o;
    }
  }
  return out;
}
const mcache = new Map();
function metricSeries(sid, metric) {
  const key = sid + '|' + metric;
  if (mcache.has(key)) return mcache.get(key);
  const s = series(sid), v = s.v, n = v.length;
  let out;
  if (metric === 'price') out = v;
  else if (metric === 'cycle_year') out = Float64Array.from(s.d, d => yearOf(d) % 4);
  else if (metric === 'month') out = Float64Array.from(s.d, d => new Date(d * DAY).getUTCMonth() + 1);
  else if (metric === 'election_day') out = electionOffset(s.d);
  else if (metric === 'fed_peak_day') out = dateOffset(s.d, FED_PEAKS);
  else if (metric === 'fed_cut_day') out = dateOffset(s.d, FED_CUTS);
  else if (metric === 'midterm_flip') out = Float64Array.from(s.d, d => midtermFlipCode(yearOf(d)));
  else if (metric === 'midterm_day' || metric === 'pres_day') {
    const cy = metric === 'midterm_day' ? 2 : 0;
    out = electionOffset(s.d).map((o, i) => yearOf(s.d[i]) % 4 === cy ? o : NaN);
  }
  else if (metric === 'up_streak' || metric === 'down_streak') {
    /* run of consecutive up/down closes ending on each day; a flat close breaks it */
    const up = metric === 'up_streak';
    out = new Float64Array(n);
    for (let i = 1; i < n; i++) out[i] = (up ? v[i] > v[i - 1] : v[i] < v[i - 1]) ? out[i - 1] + 1 : 0;
  }
  else if (metric === 'streak_ret') {
    /* total move over the current same-direction run, from the close before it began */
    out = new Float64Array(n);
    let anchor = NaN, prev = 0;
    for (let i = 1; i < n; i++) {
      const dir = Math.sign(v[i] - v[i - 1]);
      if (dir !== prev) anchor = v[i - 1];
      out[i] = dir === 0 ? 0 : v[i] / anchor - 1;
      prev = dir;
    }
  }
  else if (metric === 'dd_52w_high') { const m = rollingExtreme(v, WIN_52W, true); out = v.map((x, i) => x / m[i] - 1); }
  else if (metric === 'up_52w_low') { const m = rollingExtreme(v, WIN_52W, false); out = v.map((x, i) => x / m[i] - 1); }
  else if (metric === 'dd_alltime') { let mx = -Infinity; out = v.map(x => { mx = Math.max(mx, x); return x / mx - 1; }); }
  else if (metric === 'ret_ytd') out = ytdReturn(s);
  else if (metric === 'vs_ma50') { const m = rollingMean(v, 50); out = v.map((x, i) => x / m[i] - 1); }
  else if (metric === 'vs_ma200') { const m = rollingMean(v, 200); out = v.map((x, i) => x / m[i] - 1); }
  else if (metric in RET_DAYS) { const k = RET_DAYS[metric]; out = new Float64Array(n); for (let i = 0; i < n; i++) out[i] = i >= k ? v[i] / v[i - k] - 1 : NaN; }
  else throw new Error('unknown metric ' + metric);
  mcache.set(key, out);
  return out;
}
const PCT = id => !id.startsWith('br_') && !['price', 'up_streak', 'down_streak', 'cycle_year', 'month', 'election_day', 'midterm_day', 'pres_day', 'midterm_flip', 'fed_peak_day', 'fed_cut_day'].includes(id);
function applyOp(x, op, val) {
  if (op === '==') return x === val;
  if (op === 'has') return ((Number.isNaN(x) ? 0 : x) & val) === val;
  if (op === '<=') return x <= val;
  if (op === '>=') return x >= val;
  if (op === '<') return x < val;
  if (op === '>') return x > val;
  throw new Error('unknown operator ' + op);
}

/* engine.breadth_paths: % above 200/50/20D MA through a window around each event */
const BREADTH_PATH_METRICS = ['br_ma200', 'br_ma50', 'br_ma20'], BREADTH_PATH_MAX_EVENTS = 40;
function breadthPaths(days, u, measure, pre, post) {
  if (days.length > BREADTH_PATH_MAX_EVENTS) return {too_many: days.length, max: BREADTH_PATH_MAX_EVENTS};
  const S = Object.fromEntries(BREADTH_PATH_METRICS.map(m => [m, breadthSeries(u, m)]));
  if (BREADTH_PATH_METRICS.every(m => !S[m].v.length)) return null;
  const ms = measure ? series(measure) : null;
  const cal = ms && ms.d.length ? ms.d : S.br_ma200.d;
  const asof = (s, day) => {
    if (!s.v.length) return null;
    const k = upperBound(s.d, day) - 1;
    return k < 0 || day - s.d[k] > BREADTH_ASOF_DAYS ? null : s.v[k];
  };
  const offsets = [];
  for (let k = -pre; k <= post; k++) offsets.push(k);
  const events = [];
  for (const d of days) {
    const pos = lowerBound(cal, d);
    if (pos >= cal.length || cal[pos] - d > 7) continue;
    const dd = offsets.map(k => pos + k >= 0 && pos + k < cal.length ? cal[pos + k] : null);
    const rec = {date: iso(d), dates: dd.map(x => x === null ? null : iso(x))};
    for (const m of BREADTH_PATH_METRICS) rec[m] = dd.map(x => x === null ? null : asof(S[m], x));
    if (BREADTH_PATH_METRICS.every(m => rec[m].every(v => v === null))) continue;
    events.push(rec);
  }
  return {universe: u, offsets, metrics: BREADTH_PATH_METRICS, events,
          first: S.br_ma200.d.length ? iso(S.br_ma200.d[0]) : null};
}

/* engine.breadth_snapshot: every internal of one universe on each event date */
const BREADTH_IDS = ['br_ma200', 'br_ma50', 'br_ma20', 'br_nh', 'br_nl', 'br_rsihi', 'br_rsilo'];
function breadthSnapshot(days, u, measure) {
  const S = BREADTH_IDS.map(m => breadthSeries(u, m));
  if (S.every(s => !s.v.length)) return null;
  const ms = measure ? series(measure) : null;
  const cal = ms && ms.d.length ? ms.d : S[0].d;
  const asof = (s, day) => {
    if (!s.v.length) return null;
    const k = upperBound(s.d, day) - 1;
    return k < 0 || day - s.d[k] > BREADTH_ASOF_DAYS ? null : s.v[k];
  };
  const rows = [];
  for (const d of days) {
    const pos = cal.length ? lowerBound(cal, d) : 0;
    const day = cal.length && pos < cal.length && cal[pos] - d <= 7 ? cal[pos] : d;
    const values = S.map(s => asof(s, day));
    if (values.every(v => v === null)) continue;
    rows.push({date: iso(d), values});
  }
  const mean = xs => xs.reduce((a, x) => a + x, 0) / xs.length;
  const stats = {avg: [], median: [], n: [], hist_avg: [], hist_median: []};
  S.forEach((s, j) => {
    const xs = rows.map(r => r.values[j]).filter(x => x !== null);
    stats.avg.push(xs.length ? mean(xs) : null);
    stats.median.push(xs.length ? median([...xs].sort((a, c) => a - c)) : null);
    stats.n.push(xs.length);
    const hv = Array.from(s.v);
    stats.hist_avg.push(hv.length ? mean(hv) : null);
    stats.hist_median.push(hv.length ? median([...hv].sort((a, c) => a - c)) : null);
  });
  const last = S[0].v.length ? S[0].d[S[0].d.length - 1] : null;
  return {universe: u, metrics: BREADTH_IDS, labels: BREADTH_IDS.map(m => DATA.metricLabels[m] || m),
          events: rows, stats,
          latest: last === null ? null : {date: iso(last), values: S.map(s => asof(s, last))}};
}

/* ------------------------------------------------------------- detection */
/* drawdown-type conditions re-arm only after a new high (low): one episode = one event */
const EPISODE = {
  dd_alltime: [['<=', '<'], m => m >= 0],
  dd_52w_high: [['<=', '<'], m => m >= 0],
  up_52w_low: [['>=', '>'], m => m <= 0],
};
function findEvents(conds, minGap, mode, start, end) {
  if (!conds.length) return [];
  let baseD = null, combined = null, rearm = null;
  for (const c of conds) {
    const s = condSeries(c), m = s.m;
    if (!m.length) return [];
    const val = PCT(c.metric) ? c.value / 100 : c.value;
    const mask = new Uint8Array(m.length);
    for (let i = 0; i < m.length; i++) mask[i] = (!Number.isNaN(m[i]) && applyOp(m[i], c.op, val)) ? 1 : 0;
    const ep = EPISODE[c.metric], reset = ep && ep[0].includes(c.op) ? new Uint8Array(m.length) : null;
    if (reset) for (let i = 0; i < m.length; i++) reset[i] = !Number.isNaN(m[i]) && ep[1](m[i]) ? 1 : 0;
    if (baseD === null) { baseD = s.d; combined = mask; if (reset) rearm = reset; continue; }
    if (reset && !rearm) rearm = new Uint8Array(baseD.length);
    for (let i = 0; i < baseD.length; i++) {            // reindex(method='ffill').fillna(False)
      const j = upperBound(s.d, baseD[i]) - 1;
      if (reset && j >= 0 && reset[j]) rearm[i] = 1;
      if (!combined[i]) continue;
      combined[i] = j >= 0 ? mask[j] : 0;
    }
  }
  const lo = start ? toDay(start) : -Infinity, hi = end ? toDay(end) : Infinity;
  const days = [], arr = [], seen = []; let cnt = 0;
  for (let i = 0; i < baseD.length; i++) if (baseD[i] >= lo && baseD[i] <= hi) {
    days.push(baseD[i]); arr.push(combined[i]); if (rearm && rearm[i]) cnt++; seen.push(cnt);
  }
  if (!days.length) return [];
  if (mode === 'every_day') return days.filter((_, i) => arr[i]);
  const kept = []; let last = -1e9;
  for (let i = 0; i < arr.length; i++) {
    if (arr[i] && !(i > 0 && arr[i - 1]) && i - last >= minGap &&
        !(rearm && kept.length && seen[i] === seen[last])) { kept.push(days[i]); last = i; }
  }
  return kept;
}

/* ----------------------------------------------------------- measurement */
const fcache = new Map();
function returnFrame(sid) {
  if (fcache.has(sid)) return fcache.get(sid);
  const s = series(sid), v = s.v, n = v.length, cols = {};
  cols['52W high'] = metricSeries(sid, 'dd_52w_high');
  cols['YTD'] = metricSeries(sid, 'ret_ytd');
  for (const [l, k] of PAST) { const a = new Float64Array(n); for (let i = 0; i < n; i++) a[i] = i >= k ? v[i] / v[i - k] - 1 : NaN; cols['Last ' + l] = a; }
  for (const [l, k] of FWD) { const a = new Float64Array(n); for (let i = 0; i < n; i++) a[i] = i + k < n ? v[i + k] / v[i] - 1 : NaN; cols['Next ' + l] = a; }
  fcache.set(sid, cols);
  return cols;
}
/* rows: {pos, day, level, provisional, [col]: value} -- event_table() */
function eventTable(days, sid, cols) {
  const s = series(sid);
  if (!s.v.length || !days.length) return [];
  const frame = returnFrame(sid), out = [];
  for (const d of days) {
    const pos = lowerBound(s.d, d);
    if (pos >= s.d.length) continue;
    if (s.d[pos] - d > SNAP_TOLERANCE) continue;
    const row = {pos, day: s.d[pos], level: s.v[pos], provisional: s.p0 >= 0 && pos >= s.p0};
    for (const c of cols) row[c] = frame[c][pos];
    out.push(row);
  }
  return out;
}

/* daily close around each event rebased to the event-day close; as engine.event_paths */
const PATH_MAX_EVENTS = 100;
function eventPaths(rows, s, pre, post) {
  if (rows.length > PATH_MAX_EVENTS) return null;
  const offsets = [];
  for (let k = -pre; k <= post; k++) offsets.push(k);
  const events = rows.map(r => ({date: iso(r.day), level: s.v[r.pos], path: offsets.map(k => {
    const i = r.pos + k;
    return i >= 0 && i < s.v.length ? s.v[i] / s.v[r.pos] - 1 : null;
  })}));
  const avg = offsets.map((_, j) => {
    const xs = events.map(e => e.path[j]).filter(x => x !== null);
    return xs.length ? xs.reduce((a, b) => a + b, 0) / xs.length : null;
  });
  return {offsets, events, avg};
}
const finite = x => typeof x === 'number' && Number.isFinite(x);
function median(sorted) {
  const n = sorted.length;
  return n % 2 ? sorted[(n - 1) / 2] : (sorted[n / 2 - 1] + sorted[n / 2]) / 2;
}
function summarize(rows, cols) {
  const out = {};
  for (const c of cols) {
    const s = rows.map(r => r[c]).filter(finite), n = s.length;
    let avg = null, med = null, sd = null, se = null, mn = null, mx = null, win = null;
    if (n) {
      const sum = s.reduce((a, b) => a + b, 0);
      avg = sum / n;
      med = median([...s].sort((a, b) => a - b));
      mn = Math.min(...s); mx = Math.max(...s);
      if (!STATE_COLS.has(c)) win = s.filter(x => x > 0).length / n;
      if (n > 1) {
        let ss = 0; for (const x of s) ss += (x - avg) * (x - avg);
        sd = Math.sqrt(ss / (n - 1)); se = sd / Math.sqrt(n);
      }
    }
    out[c] = {avg, median: med, sd, se, min: mn, max: mx, win, n};
  }
  return out;
}

function conditionNow(conds) {
  const detail = []; let met = true;
  for (const c of conds) {
    const s = condSeries(c), m = s.m;
    if (!m.length) return {met: false, detail: []};
    let i = m.length - 1; while (i >= 0 && Number.isNaN(m[i])) i--;
    if (i < 0) return {met: false, detail: []};
    const val = m[i], thresh = PCT(c.metric) ? c.value / 100 : c.value;
    const ok = applyOp(val, c.op, thresh);
    met = met && ok;
    detail.push({series: c.series, metric: c.metric, label: DATA.metricLabels[c.metric],
                 value: val, pct: PCT(c.metric), op: c.op, threshold: c.value,
                 date: iso(s.d[i]), met: ok});
  }
  return {met, detail};
}

function independentN(days, sid, horizon) {
  const s = series(sid);
  if (!s.v.length || !days.length || horizon <= 0) return days.length;
  let kept = 0, last = -1e9;
  for (const d of days) {
    const pos = lowerBound(s.d, d);
    if (pos >= s.d.length) continue;
    if (pos - last >= horizon) { kept++; last = pos; }
  }
  return kept;
}

function significance(days, sid, cols, nIter) {
  const s = series(sid), length = s.v.length;
  if (!length || !days.length) return {};
  const frame = returnFrame(sid);
  const pos = days.map(d => lowerBound(s.d, d)).filter(p => p < length);
  if (!pos.length) return {};
  const k = pos.length, buf = new Float64Array(k), out = {};
  const stats = (col, shift) => {           // nanmean, nanmedian, nanmean(x > 0)
    let cnt = 0, sum = 0, pos_ = 0;
    for (let i = 0; i < k; i++) {
      const x = col[(pos[i] + shift) % length];
      if (x > 0) pos_++;
      if (x === x) { buf[cnt++] = x; sum += x; }
    }
    if (!cnt) return [NaN, NaN, pos_ / k];
    const arr = buf.subarray(0, cnt).sort();
    return [sum / cnt, median(arr), pos_ / k];
  };
  for (const c of cols) {
    const col = frame[c];
    const a = stats(col, 0);
    const dist = [[], [], []];
    for (let it = 0; it < nIter; it++) {
      const shift = Math.floor(it * length / nIter);
      const r = stats(col, shift);
      for (let j = 0; j < 3; j++) if (Number.isFinite(r[j])) dist[j].push(r[j]);
    }
    out[c] = {};
    ['avg', 'median', 'win'].forEach((stat, j) => {
      if (stat === 'win' && STATE_COLS.has(c)) { out[c][stat] = null; return; }
      if (!Number.isFinite(a[j]) || dist[j].length < 50) { out[c][stat] = null; return; }
      const sorted = Float64Array.from(dist[j]).sort(), centre = median(sorted);
      const ref = Math.abs(a[j] - centre);
      let ext = 0; for (const x of dist[j]) if (Math.abs(x - centre) >= ref) ext++;
      out[c][stat] = (1 + ext) / (dist[j].length + 1);
    });
  }
  return out;
}

function baseline(sid, cols) {
  const s = series(sid);
  if (!s.v.length) return {};
  return summarize(eventTable(Array.from(s.d), sid, cols), cols);
}

/* ------------------------------------------------------------ API shims */
function parseRequest(p) {
  const conds = (p.conditions || []).filter(c => c.series).map(c => ({
    series: c.series, metric: c.metric, op: c.op, value: parseFloat(c.value)}));
  if (!conds.length) throw new Error('add at least one condition');
  if (conds.some(c => Number.isNaN(c.value))) throw new Error('could not convert string to float');
  return {conditions: conds, measure: p.measure || defaultMeasure(conds),
          minGap: p.min_gap === undefined ? 63 : parseInt(p.min_gap),
          mode: p.mode || 'first_entry', start: p.start || null, end: p.end || null,
          topN: Math.max(0, parseInt(p.top_n) || 0), topCol: p.top_col || 'Last 1D',
          topDir: p.top_dir === 'highest' ? 'highest' : 'lowest'};
}
/* greedy in rank order, skipping anything within minGap bars of a kept event (engine.top_events) */
function topEvents(table, n, col, dir, minGap) {
  if (!RETURN_COLS.includes(col)) throw new Error(`unknown ranking column '${col}'`);
  const sign = dir === 'lowest' ? 1 : -1;
  const order = table.map((r, i) => i).filter(i => finite(table[i][col]))
    .sort((a, b) => sign * (table[a][col] - table[b][col]) || a - b);
  const kept = [];
  for (const i of order) {
    if (kept.length === n) break;
    if (minGap && kept.some(j => Math.abs(table[i].pos - table[j].pos) < minGap)) continue;
    kept.push(i);
  }
  return kept.sort((a, b) => a - b).map(i => table[i]);
}
const N_ITER = 2000;

function study(payload) {
  const kw = parseRequest(payload), cols = RETURN_COLS;
  let days = findEvents(kw.conditions, kw.minGap, kw.mode, kw.start, kw.end);
  let table = eventTable(days, kw.measure, cols);
  const nMatched = table.length;
  if (kw.topN && table.length) {
    table = topEvents(table, kw.topN, kw.topCol, kw.topDir, kw.minGap);
    days = table.map(r => r.day);
  }
  const toRec = r => {
    const rec = {date: iso(r.day), level: Number(r.level.toFixed(6)), provisional: r.provisional};
    for (const c of cols) rec[c] = finite(r[c]) ? r[c] : null;
    return rec;
  };
  const s = series(kw.measure);
  let latest = null;
  if (s.v.length) {
    const lt = eventTable([s.d[s.d.length - 1]], kw.measure, cols);
    if (lt.length) {
      latest = toRec(lt[0]);
      latest.is_event = !!(table.length && table[table.length - 1].day === lt[0].day);
    }
  }
  const step = Math.max(1, Math.floor(s.v.length / 1400)), idx = [];
  for (let i = 0; i < s.v.length; i += step) idx.push(i);
  if (s.v.length && idx[idx.length - 1] !== s.v.length - 1) idx.push(s.v.length - 1);
  const meta = DATA.series.find(x => x.id === kw.measure) || {};
  const win = (k, d) => Math.min(Math.max(parseInt(payload[k] == null || payload[k] === '' ? d : payload[k]), 0), 378);
  const paths = table.length ? eventPaths(table, s, win('path_pre', 10), win('path_post', 21)) : null;
  const brM = DATA.metricLabels[payload.br_m] && isBreadth(payload.br_m) ? payload.br_m : 'br_ma200';
  const breadth = table.length ? breadthAround(table.map(r => r.day), payload.br_u || 'SPX', brM, kw.measure) : null;
  const breadth_snap = table.length ? breadthSnapshot(table.map(r => r.day), payload.br_u || 'SPX', kw.measure) : null;
  const breadth_paths = table.length ? breadthPaths(table.map(r => r.day), payload.br_u || 'SPX', kw.measure,
    win('bp_pre', 63), win('bp_post', 126)) : null;
  return {
    kw, table, days,
    json: {
      cols, events: table.map(toRec), stats: summarize(table, cols),
      baseline: baseline(kw.measure, cols), n_events: table.length, n_matched: nMatched,
      pvals: days.length ? significance(days, kw.measure, cols, N_ITER) : {},
      independent: days.length ? Object.fromEntries(cols.map(c => [c, independentN(days, kw.measure, COL_DAYS[c])])) : {},
      n_iter: N_ITER, latest, now: conditionNow(kw.conditions),
      measure: {name: meta.name, ticker: meta.ticker}, measure_id: kw.measure,
      chart: {dates: idx.map(i => iso(s.d[i])), levels: idx.map(i => s.v[i]),
              events: table.map(r => iso(r.day))},
      paths, breadth, breadth_snap, breadth_paths,
    },
  };
}

function rotation(payload) {
  const kw = parseRequest(payload);
  const days = findEvents(kw.conditions, kw.minGap, kw.mode, kw.start, kw.end);
  const rows = [];
  for (const rec of DATA.series) {
    const table = days.length ? eventTable(days, rec.id, FWD_COLS) : [];
    if (!table.length) continue;
    const st = summarize(table, FWD_COLS);
    if (!FWD_COLS.some(c => st[c].n)) continue;
    rows.push({id: rec.id, name: rec.name, grp: rec.grp, sector: rec.sector, ticker: rec.ticker, stats: st});
  }
  return {kw, days, rows};
}

/* Python's repr() for floats, so CSV exports match the local app byte for byte */
function pyFloat(x) {
  if (Number.isInteger(x)) return x.toFixed(1);
  const a = Math.abs(x);
  if (a !== 0 && (a < 1e-4 || a >= 1e16)) {
    const [m, e] = x.toExponential().split('e');
    const ex = parseInt(e);
    return m + 'e' + (ex < 0 ? '-' : '+') + String(Math.abs(ex)).padStart(2, '0');
  }
  return String(x);
}
const rnd = (x, d) => Number(x.toFixed(d));
function csvCell(v) {
  const s = String(v);
  return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s;
}
const csvLine = arr => arr.map(csvCell).join(',') + '\r\n';

function studyCSV(payload) {
  const {table, json} = study(payload), cols = json.cols;
  let out = csvLine(['date', 'level', 'provisional', ...cols]);
  const rowOut = (label, r) => csvLine([label, pyFloat(rnd(r.level, 4)), r.provisional ? 1 : 0,
    ...cols.map(c => finite(r[c]) ? pyFloat(rnd(r[c], 6)) : '')]);
  for (const r of table) out += rowOut(iso(r.day), r);
  const s = series(json.measure_id);
  if (s.v.length) {
    const lt = eventTable([s.d[s.d.length - 1]], json.measure_id, cols);
    if (lt.length) out += rowOut(`LATEST ${iso(lt[0].day)} (reference, not an event)`, lt[0]);
  }
  const fmt = (v, d) => v === null || v === undefined ? '' : pyFloat(rnd(v, d));
  for (const [label, key] of [['Average', 'avg'], ['Median', 'median'], ['Std dev', 'sd'], ['Std error', 'se'],
                              ['Min', 'min'], ['Max', 'max'], ['Win rate', 'win'], ['N', 'n']])
    out += csvLine([label, '', '', ...cols.map(c => key === 'n' ? json.stats[c].n : fmt(json.stats[c][key], 6))]);
  out += csvLine(['N independent', '', '', ...cols.map(c => json.independent[c] ?? '')]);
  for (const [label, key] of [['p-value (average)', 'avg'], ['p-value (median)', 'median'], ['p-value (win rate)', 'win']])
    out += csvLine([label, '', '', ...cols.map(c => fmt(json.pvals[c]?.[key], 4))]);
  for (const [label, key] of [['Baseline average', 'avg'], ['Baseline median', 'median'], ['Baseline win rate', 'win']])
    out += csvLine([label, '', '', ...cols.map(c => fmt(json.baseline[c]?.[key], 6))]);
  return out;
}

function rotateJSON(payload) {
  const {kw, days, rows} = rotation(payload);
  return {cols: FWD_COLS, n_events: days.length, dates: days.map(iso), now: conditionNow(kw.conditions),
          rows: rows.map(r => ({id: r.id, name: r.name, grp: r.grp, sector: r.sector, ticker: r.ticker,
            stats: Object.fromEntries(FWD_COLS.map(c => [c, {avg: r.stats[c].avg, median: r.stats[c].median,
                                                            win: r.stats[c].win, n: r.stats[c].n}]))}))};
}
function rotateCSV(payload) {
  const {rows} = rotation(payload), cols = FWD_COLS;
  let out = csvLine(['group', 'name', 'ticker', 'sector', ...['avg', 'median', 'win', 'n'].flatMap(k => cols.map(c => k + ' ' + c))]);
  for (const r of rows) {
    const line = [r.grp, r.name, r.ticker, r.sector || ''];
    for (const key of ['avg', 'median', 'win', 'n'])
      for (const c of cols) {
        const v = r.stats[c][key];
        line.push(v === null ? '' : key === 'n' ? v : pyFloat(rnd(v, 6)));
      }
    out += csvLine(line);
  }
  return out;
}

/* ------------------------------------------------- fixed period (engine.period_returns) */
const PERIOD_AFTER = [['First 3M', 63], ['First 6M', 126], ['First 12M', 252]];   // engine.PERIOD_AFTER
const PERIOD_POST = [['After 3M', 63], ['After 6M', 126], ['After 12M', 252]];     // engine.PERIOD_POST (from To)
const PERIOD_COLS = ['Return', 'Annualised', 'vs S&P 500', 'Max drawdown', 'Volatility',
  ...PERIOD_AFTER.map(([c]) => c), ...PERIOD_POST.map(([c]) => c)];
function periodReturns(p) {
  if (!p.start || !p.end) throw new Error('pick both From and To dates');
  const t0 = toDay(p.start);
  let t1 = toDay(p.end);
  if (t1 <= t0) throw new Error('To must be after From');
  const spx = series('ac:s_p500');
  if (spx.d.length) t1 = Math.min(t1, spx.d[spx.d.length - 1]);
  const win = s => {
    if (!s.d.length) return null;
    const i0 = upperBound(s.d, t0) - 1, i1 = upperBound(s.d, t1) - 1;
    if (i0 < 0 || i1 <= i0) return null;
    const tolEnd = i1 === s.d.length - 1 ? 75 : SNAP_TOLERANCE;   // engine.END_LAG
    if (t0 - s.d[i0] > SNAP_TOLERANCE || t1 - s.d[i1] > tolEnd) return null;
    return [i0, i1];
  };
  const ws = win(spx), spxRet = ws ? spx.v[ws[1]] / spx.v[ws[0]] - 1 : null;
  const rows = [], skipped = [];
  for (const rec of DATA.series) {
    const s = series(rec.id), w = win(s);
    if (!w) { if (s.d.length) skipped.push(rec.name); continue; }
    const [i0, i1] = w, v = s.v, days = s.d[i1] - s.d[i0], ret = v[i1] / v[i0] - 1;
    let peak = v[i0], mdd = 0, sum = 0, n = 0;
    const daily = [];
    for (let i = i0; i <= i1; i++) {
      if (v[i] > peak) peak = v[i];
      mdd = Math.min(mdd, v[i] / peak - 1);
      if (i > i0) { const r = v[i] / v[i - 1] - 1; daily.push(r); sum += r; n++; }
    }
    let vol = null;
    if (n > 1) { const m = sum / n; let ss = 0; for (const r of daily) ss += (r - m) ** 2; vol = Math.sqrt(ss / (n - 1)) * Math.sqrt(252); }
    rows.push({id: rec.id, name: rec.name, grp: rec.grp, sector: rec.sector, ticker: rec.ticker,
      from: iso(s.d[i0]), to: iso(s.d[i1]), sessions: i1 - i0, stats: {
        'Return': ret,
        'Annualised': days >= 360 && ret > -1 ? Math.pow(1 + ret, 365.25 / days) - 1 : null,
        'vs S&P 500': spxRet === null ? null : ret - spxRet,
        'Max drawdown': mdd, 'Volatility': vol,
        ...Object.fromEntries(PERIOD_AFTER.map(([c, k]) => [c, i0 + k < v.length ? v[i0 + k] / v[i0] - 1 : null])),
        ...Object.fromEntries(PERIOD_POST.map(([c, k]) => [c, i1 + k < v.length ? v[i1 + k] / v[i1] - 1 : null]))}});
  }
  return {rows, cols: PERIOD_COLS, skipped, start: iso(t0), end: iso(t1), spx: spxRet};
}
function periodCSV(p) {
  const res = periodReturns(p);
  let out = csvLine(['group', 'name', 'ticker', 'sector', 'from', 'to', 'sessions', ...res.cols]);
  for (const r of res.rows)
    out += csvLine([r.grp, r.name, r.ticker, r.sector || '', r.from, r.to, r.sessions,
      ...res.cols.map(c => r.stats[c] === null ? '' : pyFloat(rnd(r.stats[c], 6)))]);
  return out;
}

/* ----------------------------------------------------------- seasonality */
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'];
const CYCLE = [[1, 'Post-election'], [2, 'Midterm'], [3, 'Pre-election'], [0, 'Election']];
const RECENT_YEARS = 10;
const parts = day => { const t = new Date(day * DAY);           // [year, month 1-12, weekday Mon=0]
  return [t.getUTCFullYear(), t.getUTCMonth() + 1, (t.getUTCDay() + 6) % 7]; };
function lastWeekday(y, m) {                  // engine._last_weekday, as days since epoch
  let d = Math.round(Date.UTC(y, m, 0) / DAY);
  while (parts(d)[2] >= 5) d--;
  return d;
}
const mean = a => a.reduce((x, y) => x + y, 0) / a.length;
function bucket(s, labels) {                  // engine._bucket
  const n = s.length;
  const out = {avg: null, median: null, sd: null, win: null, best: null, worst: null,
               best_at: null, worst_at: null, n};
  if (!n) return out;
  out.avg = mean(s);
  out.median = median([...s].sort((a, b) => a - b));
  if (n > 1) { let ss = 0; for (const x of s) ss += (x - out.avg) ** 2; out.sd = Math.sqrt(ss / (n - 1)); }
  out.win = s.filter(x => x > 0).length / n;
  let hi = 0, lo = 0;
  for (let i = 1; i < n; i++) { if (s[i] > s[hi]) hi = i; if (s[i] < s[lo]) lo = i; }
  out.best = s[hi]; out.worst = s[lo];
  if (labels) { out.best_at = labels[hi]; out.worst_at = labels[lo]; }
  return out;
}
/* line-for-line port of engine.seasonality() */
function seasonality(sid, startYear, endYear, cycle) {
  const s = series(sid), n = s.v.length;
  if (!n) return null;
  const P = Array.from(s.d, parts), lastDay = s.d[n - 1], [LY, LM] = P[n - 1];
  /* month-end and year-end closes, in date order */
  const mKey = [], mClose = [], yKey = [], yClose = [];
  for (let i = 0; i < n; i++) {
    const k = P[i][0] * 12 + P[i][1] - 1;
    if (mKey[mKey.length - 1] === k) mClose[mClose.length - 1] = s.v[i]; else { mKey.push(k); mClose.push(s.v[i]); }
    if (yKey[yKey.length - 1] === P[i][0]) yClose[yClose.length - 1] = s.v[i]; else { yKey.push(P[i][0]); yClose.push(s.v[i]); }
  }
  const mk = [], mret = [];
  for (let i = 1; i < mKey.length; i++)
    if (mKey[i] - mKey[i - 1] === 1) { mk.push(mKey[i]); mret.push(mClose[i] / mClose[i - 1] - 1); }
  const years = mk.map(k => Math.floor(k / 12)), months = mk.map(k => k % 12 + 1);
  const yy = [], yret = [];
  for (let i = 1; i < yKey.length; i++)
    if (yKey[i] - yKey[i - 1] === 1) { yy.push(yKey[i]); yret.push(yClose[i] / yClose[i - 1] - 1); }

  const liveM = LY * 12 + LM - 1;
  const mPartial = lastDay < lastWeekday(LY, LM), yPartial = lastDay < lastWeekday(LY, 12);
  const lo = startYear ? parseInt(startYear) : -1e9, hi = endYear ? parseInt(endYear) : 1e9;
  const ph = cycle === null || cycle === undefined || cycle === '' ? null : parseInt(cycle);
  const phase = y => ph === null || y % 4 === ph;
  const inwin = years.map(y => y >= lo && y <= hi && phase(y));
  const done = inwin.map((w, i) => w && !(mk[i] === liveM && mPartial));
  const ywin = yy.map(y => y >= lo && y <= hi && phase(y));
  const ydone = ywin.map((w, i) => w && !(yy[i] === LY && yPartial));

  const gridYears = [...new Set([...years.filter((_, i) => inwin[i]), ...yy.filter((_, i) => ywin[i])])]
    .sort((a, b) => b - a);
  const grid = gridYears.map(y => {
    const row = {year: y, m: Array(12).fill(null), year_ret: null, partial_m: null,
                 partial_y: y === LY && yPartial};
    for (let i = 0; i < mk.length; i++) if (inwin[i] && years[i] === y) row.m[months[i] - 1] = mret[i];
    if (y === LY && mPartial) row.partial_m = LM;
    const j = yy.indexOf(y);
    if (j >= 0) row.year_ret = yret[j];
    return row;
  });

  const pick = (arr, mask) => arr.filter((_, i) => mask[i]);
  const doneR = pick(mret, done), doneY = pick(years, done);
  const allAvg = doneR.length ? mean(doneR) : null;
  const recentLo = doneY.length ? Math.max(...doneY) - RECENT_YEARS + 1 : null;
  const by_month = [];
  for (let mo = 1; mo <= 12; mo++) {
    const sel = done.map((d, i) => d && months[i] === mo);
    const b = bucket(pick(mret, sel), pick(years, sel));
    b.t = b.sd && allAvg !== null ? (b.avg - allAvg) / (b.sd / Math.sqrt(b.n)) : null;
    const rs = sel.map((x, i) => x && recentLo !== null && years[i] >= recentLo);
    const rv = pick(mret, rs);
    b.recent_avg = rv.length ? mean(rv) : null;
    b.recent_n = rv.length;
    b.label = MONTHS[mo - 1];
    by_month.push(b);
  }
  const every = bucket(doneR, doneY); every.label = 'All months';

  const cycles = CYCLE.map(([k, lbl]) => {
    const sel = ydone.map((d, i) => d && yy[i] % 4 === k);
    const b = bucket(pick(yret, sel), pick(yy, sel));
    b.label = lbl; b.now = LY % 4 === k;
    return b;
  });
  const annual = bucket(pick(yret, ydone), pick(yy, ydone)); annual.label = 'All years';

  const wd = Array.from({length: 7}, () => []);
  for (let i = 1; i < n; i++) if (P[i][0] >= lo && P[i][0] <= hi && phase(P[i][0])) wd[P[i][2]].push(s.v[i] / s.v[i - 1] - 1);
  const weekday = [];
  wd.forEach((v, k) => { if (v.length) { const b = bucket(v); b.label = WEEKDAYS[k]; weekday.push(b); } });

  /* average YTD path by session of the year over complete years in the window */
  const base = new Map(yKey.map((y, i) => [y, yClose[i]])), paths = new Map(), segIdx = new Map();
  for (let i = 0; i < yy.length; i++) if (ywin[i]) { paths.set(yy[i], []); segIdx.set(yy[i], []); }
  for (let i = 0; i < n; i++) {
    const y = P[i][0];
    if (paths.has(y)) { paths.get(y).push(s.v[i] / base.get(y - 1) - 1); segIdx.get(y).push(i); }
  }
  const complete = pick(yy, ydone);
  const path = {all: [], recent: [], current: null, current_year: null,
                n_all: complete.length, n_recent: 0, month_starts: []};
  if (complete.length) {
    const span = Math.trunc(median(complete.map(y => paths.get(y).length).sort((a, b) => a - b)));
    const rec = complete.filter(y => y > complete[complete.length - 1] - RECENT_YEARS);
    path.n_recent = rec.length;
    const avgPath = ys => Array.from({length: span}, (_, k) =>
      mean(ys.map(y => { const a = paths.get(y); return k < a.length ? a[k] : a[a.length - 1]; })));
    path.all = avgPath(complete); path.recent = avgPath(rec);
    for (let mo = 1; mo <= 12; mo++) {
      const ks = [];
      for (const y of complete) {
        const f = segIdx.get(y).findIndex(i => P[i][1] >= mo);
        if (f >= 0) ks.push(f);
      }
      path.month_starts.push(ks.length ? median(ks.sort((a, b) => a - b)) : null);
    }
  }
  if (yPartial && paths.has(LY)) { path.current = paths.get(LY); path.current_year = LY; }

  const meta = DATA.series.find(x => x.id === sid) || {};
  return {by_month, all_months: every, grid, cycle: cycles, annual, weekday, path,
          recent_years: RECENT_YEARS, recent_from: recentLo, cycle_filter: ph, last_date: iso(lastDay),
          live_month: mPartial ? LM : null, measure: {name: meta.name, ticker: meta.ticker}};
}
function seasonalJSON(p) {
  const sid = p.series || 'ac:s_p500';
  const res = seasonality(sid, p.start_year, p.end_year, p.cycle);
  if (!res) throw new Error('no prices for ' + sid);
  return res;
}
function seasonalCSV(p) {
  const res = seasonalJSON(p);
  const fmt = (v, d = 6) => v === null || v === undefined ? '' : pyFloat(rnd(v, d));
  let out = csvLine(['year', ...MONTHS, 'Year']);
  for (const r of res.grid)
    out += csvLine([r.year + (r.partial_y ? ' (YTD)' : ''), ...r.m.map(v => fmt(v)), fmt(r.year_ret)]);
  for (const [label, key] of [['Average', 'avg'], ['Median', 'median'], ['Std dev', 'sd'], ['Win rate', 'win'],
                              ['Best', 'best'], ['Worst', 'worst'], ['N', 'n'], ['t vs all months', 't'],
                              [`Average last ${res.recent_years} years`, 'recent_avg']]) {
    const line = [label, ...res.by_month.map(b => key === 'n' ? b.n : fmt(b[key], key === 't' ? 4 : 6))];
    line.push(key === 'n' ? res.annual.n : (key === 't' || key === 'recent_avg') ? '' : fmt(res.annual[key]));
    out += csvLine(line);
  }
  return out;
}

const json = (obj, status) => new Response(JSON.stringify(obj), {status: status || 200,
  headers: {'Content-Type': 'application/json'}});
const realFetch = window.fetch.bind(window);
window.fetch = async function (input, init) {
  const url = typeof input === 'string' ? input : input.url;
  if (!url.startsWith('/api/')) return realFetch(input, init);
  await READY;
  await new Promise(r => setTimeout(r, 30));      // let "Running…" paint before heavy work
  const body = init && init.body ? JSON.parse(init.body) : {};
  try {
    if (url.startsWith('/api/stock/'))                     // one S&P 1500 stock's history (Stocks page)
      return json(await loadSide('stocks/' + decodeURIComponent(url.slice(11)).replace(/[^A-Za-z0-9_.\-]/g, '') + '.bin'));
    switch (url) {
      case '/api/series': return json(DATA.seriesList);
      case '/api/metrics': return json(DATA.metrics);
      case '/api/status': return json(DATA.status);
      case '/api/study': return json(study(body).json);
      case '/api/rotate': return json(rotateJSON(body));
      case '/api/export.csv': return new Response(studyCSV(body), {headers: {'Content-Type': 'text/csv'}});
      case '/api/rotate.csv': return new Response(rotateCSV(body), {headers: {'Content-Type': 'text/csv'}});
      case '/api/period': return json(periodReturns(body));
      case '/api/period.csv': return new Response(periodCSV(body), {headers: {'Content-Type': 'text/csv'}});
      case '/api/seasonal': return json(seasonalJSON(body));
      case '/api/seasonal.csv': return new Response(seasonalCSV(body), {headers: {'Content-Type': 'text/csv'}});
      case '/api/valuation': return json(await loadValuation());
      case '/api/internals': return json(await loadSide('internals.bin'));
      case '/api/stocks': return json(await loadSide('stocks.bin'));
      case '/api/update': return json({status: 'unavailable', error: 'read-only website'}, 403);
      default: return json({error: 'not found'}, 404);
    }
  } catch (e) {
    return json({error: e.message}, 400);
  }
};

/* exposed for verification against the local app */
window.EventStudySite = {ready: READY, study: p => study(p).json, rotate: rotateJSON,
                         studyCSV, rotateCSV, period: periodReturns, periodCSV, seasonal: seasonalJSON, seasonalCSV,
                         get data() { return DATA; }};

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', unlock);
else unlock();
READY.then(() => {
  const built = DATA.built ? ` · site built ${DATA.built}` : '';
  const p = document.getElementById('p-data');
  if (p && built) setTimeout(() => { if (!p.textContent.includes('site built')) p.insertAdjacentHTML('beforeend', `<span class="muted">${built}</span>`); }, 1500);
}).catch(e => {
  document.body.insertAdjacentHTML('afterbegin', `<div style="padding:16px;color:var(--neg,#f2555a)">Could not load data: ${e.message}</div>`);
});
})();
