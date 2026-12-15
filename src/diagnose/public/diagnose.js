/* vmray-mcp /diagnose page. No framework, no build step, no inline script (CSP script-src 'self').
 * Every value from the server is put into the page with textContent / DOM nodes, never as HTML: log lines and
 * refusal reasons can carry attacker-chosen text. */
/* global document, window, fetch, location, navigator, URLSearchParams, Blob, URL, setTimeout, clearTimeout */
'use strict';

(function () {
  const $ = (id) => document.getElementById(id);

  /** el('td', { class: 'num' }, 'text' | Node | [..]) — text only, never HTML. */
  function el(tag, attrs, children) {
    const n = document.createElement(tag);
    for (const [k, v] of Object.entries(attrs || {})) {
      if (v === undefined || v === null || v === false) continue;
      if (k === 'class') n.className = v;
      else if (k === 'on') for (const [ev, fn] of Object.entries(v)) n.addEventListener(ev, fn);
      else n.setAttribute(k, String(v));
    }
    const add = (c) => {
      if (c === undefined || c === null) return;
      if (Array.isArray(c)) c.forEach(add);
      else n.appendChild(c instanceof window.Node ? c : document.createTextNode(String(c)));
    };
    add(children);
    return n;
  }

  function clear(n) { while (n.firstChild) n.removeChild(n.firstChild); return n; }

  function toast(msg) {
    const t = $('toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toast.timer);
    toast.timer = setTimeout(() => { t.hidden = true; }, 2600);
  }

  async function api(path, init) {
    const res = await fetch(path, Object.assign({ credentials: 'same-origin', headers: { Accept: 'application/json' } }, init || {}));
    if (res.status === 401) { location.reload(); throw new Error('signed out'); }
    if (!res.ok) throw new Error('HTTP ' + res.status);
    const type = res.headers.get('content-type') || '';
    return type.includes('json') ? res.json() : res.text();
  }

  const fmtTime = (iso) => (iso ? String(iso).replace('T', ' ').replace(/\.\d+Z$/, 'Z') : '');
  const sevBadge = (s) => el('span', { class: 'badge sev-' + s }, s === 'error' ? 'err' : s);

  function requestChip(id) {
    if (!id) return '';
    return el('button', { type: 'button', class: 'chip', title: 'Show every log line of this request', on: { click: (e) => { e.stopPropagation(); showRequest(id); } } }, id.slice(0, 8));
  }

  function table(target, columns, rows, emptyText) {
    const t = clear($(target));
    t.appendChild(el('thead', null, el('tr', null, columns.map((c) => el('th', null, c.label)))));
    const body = el('tbody');
    if (!rows.length) body.appendChild(el('tr', null, el('td', { colspan: columns.length, class: 'empty' }, emptyText || 'nothing yet')));
    for (const r of rows) body.appendChild(el('tr', null, columns.map((c) => el('td', { class: c.cls }, c.value(r)))));
    t.appendChild(body);
  }

  // ---------------------------------------------------------------- tabs
  const TABS = ['overview', 'logs', 'calls', 'upstream', 'auth', 'token', 'env'];
  const loaded = {};
  function showTab() {
    const name = TABS.includes(location.hash.slice(1)) ? location.hash.slice(1) : 'overview';
    for (const t of TABS) $('tab-' + t).hidden = t !== name;
    for (const a of document.querySelectorAll('.tabs a')) a.classList.toggle('active', a.getAttribute('href') === '#' + name);
    if (name === 'logs') startLogs();
    else stopLogs();
    if (!loaded[name] || name === 'calls' || name === 'upstream' || name === 'auth') {
      loaded[name] = true;
      ({ calls: loadCalls, upstream: loadUpstream, auth: loadAuth, env: loadEnv }[name] || (() => {}))();
    }
  }
  window.addEventListener('hashchange', showTab);

  // ---------------------------------------------------------------- overview
  const AREA_LABELS = { config: 'Configuration', vmray: 'VMRay', oauth: 'Sign-in (OAuth)', store: 'Local store', activity: 'Activity (24 h)' };
  function renderSummary(s, live) {
    const v = $('verdict');
    v.className = 'pill sev-' + s.verdict;
    const n = s.counts || {};
    const plural = (k, word) => (n[k] ? n[k] + ' ' + word + (n[k] === 1 ? '' : 's') : null);
    v.textContent = s.verdict === 'ok' || s.verdict === 'info' ? 'all good' : [plural('error', 'error'), plural('warn', 'warning')].filter(Boolean).join(' · ');
    const b = s.build || {};
    $('meta').textContent = 'version ' + b.version + (b.git_sha ? ' (' + b.git_sha + ')' : '') + ' · node ' + s.node
      + (s.uptime_sec !== null ? ' · up ' + Math.round(s.uptime_sec / 60) + ' min' : '')
      + ' · groups on: ' + (s.groups_enabled.join(', ') || '–') + ' · checked ' + fmtTime(s.generated_at) + (live ? ' (live)' : ' (quick)');
    $('overview-note').textContent = live ? 'Live checks done: VMRay and the identity provider were contacted (read-only).' : 'Quick checks (no network). Live checks are running…';
    const cards = clear($('cards'));
    for (const a of s.areas) {
      const card = el('article', { class: 'card' }, [
        el('header', null, [el('h3', null, [AREA_LABELS[a.area] || a.area, el('span', { class: 'ms' }, a.ms + ' ms')]), el('span', { class: 'pill sev-' + a.verdict }, a.verdict === 'error' ? 'error' : a.verdict)]),
      ]);
      const order = { error: 0, warn: 1, info: 2, ok: 3 };
      for (const f of a.findings.slice().sort((x, y) => order[x.severity] - order[y.severity])) {
        card.appendChild(el('div', { class: 'finding' }, [
          sevBadge(f.severity),
          el('div', { class: 'title' }, f.title),
          f.detail ? el('div', { class: 'detail' }, f.detail) : null,
          f.fix && f.severity !== 'ok' ? el('div', { class: 'fix' }, f.fix) : null,
          el('div', { class: 'id' }, f.id),
        ]));
      }
      cards.appendChild(card);
    }
  }

  async function loadSummary(live) {
    const btn = $('run-live');
    btn.disabled = true;
    try {
      renderSummary(await api('/diagnose/api/summary?network=' + (live ? '1' : '0')), live);
    } catch (e) {
      toast('Checks failed: ' + e.message);
    } finally {
      btn.disabled = false;
    }
  }
  $('run-live').addEventListener('click', () => loadSummary(true));

  $('copy-report').addEventListener('click', async () => {
    try {
      const text = await api('/diagnose/api/report');
      try {
        await navigator.clipboard.writeText(text);
        toast('Report copied (paste-safe).');
      } catch {
        $('report-text').value = text;
        $('report-dialog').showModal();
      }
    } catch (e) {
      toast('Report failed: ' + e.message);
    }
  });

  // ---------------------------------------------------------------- logs
  // gen: bumped by every reload (new filter); a poll answered after a reload belongs to the old filter and is dropped
  const logState = { lines: [], lastSeq: undefined, timer: null, delay: 2000, paused: false, running: false, gen: 0 };
  const MAX_SHOWN = 3000;

  function logParams() {
    const p = new URLSearchParams();
    for (const [k, v] of new window.FormData($('log-filters')).entries()) if (String(v).trim()) p.set(k, String(v).trim());
    return p;
  }

  function lineText(l) {
    const keys = ['tool', 'code', 'status', 'outcome', 'endpoint', 'reason', 'user', 'actor', 'ms'];
    const extra = keys.filter((k) => l[k] !== undefined && l[k] !== null).map((k) => k + '=' + (typeof l[k] === 'object' ? JSON.stringify(l[k]) : l[k]));
    return fmtTime(l.t) + ' ' + String(l.level).toUpperCase().padEnd(5) + ' ' + String(l.ch).padEnd(8) + ' ' + l.msg + (extra.length ? '  ' + extra.join(' ') : '') + (l.request_id ? '  req=' + l.request_id : '');
  }

  function renderLine(l) {
    const keys = ['tool', 'code', 'status', 'outcome', 'endpoint', 'reason', 'user', 'actor', 'ms'];
    const extra = keys.filter((k) => l[k] !== undefined && l[k] !== null).map((k) => k + '=' + (typeof l[k] === 'object' ? JSON.stringify(l[k]) : l[k])).join(' ');
    const row = el('div', { class: 'line lvl-' + l.level }, [
      el('span', { class: 't' }, fmtTime(l.t) + ' '),
      el('span', { class: 'badge sev-' + (l.level === 'debug' ? 'info' : l.level === 'info' ? 'ok' : l.level) }, l.level),
      ' ', el('span', { class: 'ch' }, l.ch), ' ', l.msg, extra ? '  ' + extra + ' ' : ' ', requestChip(l.request_id),
    ]);
    row.addEventListener('click', () => {
      const open = row.querySelector('pre');
      if (open) open.remove(); else row.appendChild(el('pre', null, JSON.stringify(l, null, 2)));
    });
    return row;
  }

  function renderLogs() {
    const box = clear($('log-list'));
    if (!logState.lines.length) box.appendChild(el('div', { class: 'empty' }, 'No matching lines in the buffer.'));
    for (const l of logState.lines) box.appendChild(renderLine(l));
    box.scrollTop = box.scrollHeight;
  }

  async function fetchLogs(fresh) {
    const gen = fresh ? ++logState.gen : logState.gen;
    const p = logParams();
    if (!fresh && logState.lastSeq !== undefined) p.set('after', String(logState.lastSeq));
    else p.set('limit', '1000');
    const r = await api('/diagnose/api/logs?' + p.toString());
    if (gen !== logState.gen) return;
    if (fresh) logState.lines = r.lines;
    else if (r.lines.length) {
      const box = $('log-list');
      const empty = box.querySelector('.empty');
      if (empty) empty.remove();
      const nearBottom = box.scrollHeight - box.scrollTop - box.clientHeight < 40;
      for (const l of r.lines) box.appendChild(renderLine(l));
      logState.lines = logState.lines.concat(r.lines);
      if (logState.lines.length > MAX_SHOWN) {
        const drop = logState.lines.length - MAX_SHOWN;
        logState.lines = logState.lines.slice(drop);
        for (let i = 0; i < drop && box.firstChild; i++) box.removeChild(box.firstChild);
      }
      if (nearBottom) box.scrollTop = box.scrollHeight;
    }
    logState.lastSeq = r.last_seq;
    if (fresh) renderLogs();
    $('log-status').textContent = logState.lines.length + ' line(s)' + (r.truncated ? ' (more match: narrow the filter)' : '') + (logState.paused ? ' · paused' : $('log-follow').checked ? ' · following' : '');
  }

  function schedule() {
    clearTimeout(logState.timer);
    if (!logState.running || logState.paused || !$('log-follow').checked) return;
    logState.timer = setTimeout(async () => {
      try {
        await fetchLogs(false);
        logState.delay = 2000;
      } catch (e) {
        logState.delay = Math.min(logState.delay * 2, 30000);
        $('log-status').textContent = 'connection problem (' + e.message + '), retrying in ' + Math.round(logState.delay / 1000) + ' s';
      }
      schedule();
    }, logState.delay);
  }

  async function reloadLogs() {
    logState.lastSeq = undefined;
    try { await fetchLogs(true); } catch (e) { toast('Logs failed: ' + e.message); }
    schedule();
  }

  function startLogs() {
    if (logState.running) return;
    logState.running = true;
    void reloadLogs();
  }
  function stopLogs() { logState.running = false; clearTimeout(logState.timer); }

  function showRequest(id) {
    const f = $('log-filters');
    f.elements.namedItem('request').value = id;
    f.elements.namedItem('since').value = '';
    if (location.hash !== '#logs') location.hash = '#logs';
    void reloadLogs();
  }

  $('log-filters').addEventListener('submit', (e) => { e.preventDefault(); void reloadLogs(); });
  $('log-clear').addEventListener('click', () => { $('log-filters').reset(); void reloadLogs(); });
  $('log-follow').addEventListener('change', schedule);
  $('log-pause').addEventListener('click', () => {
    logState.paused = !logState.paused;
    $('log-pause').textContent = logState.paused ? 'Resume' : 'Pause';
    if (!logState.paused) void fetchLogs(false).catch(() => undefined);
    schedule();
  });
  $('log-copy').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(logState.lines.map(lineText).join('\n')); toast('Copied ' + logState.lines.length + ' line(s).'); } catch { toast('The browser did not allow copying.'); }
  });
  $('log-download').addEventListener('click', () => {
    const blob = new Blob([logState.lines.map((l) => JSON.stringify(l)).join('\n') + '\n'], { type: 'application/x-ndjson' });
    const a = el('a', { href: URL.createObjectURL(blob), download: 'vmray-mcp-logs.ndjson' });
    document.body.appendChild(a); a.click(); a.remove();
  });

  // ---------------------------------------------------------------- tool calls / VMRay calls
  async function loadCalls() {
    try {
      const [a, ev] = await Promise.all([api('/diagnose/api/activity'), api('/diagnose/api/events?type=tool_call&limit=200')]);
      $('calls-window').textContent = '(last ' + a.window_hours + ' h)';
      table('tool-stats', [
        { label: 'tool', value: (t) => t.tool }, { label: 'calls', cls: 'num', value: (t) => t.calls }, { label: 'ok', cls: 'num', value: (t) => t.ok },
        { label: 'errors', cls: 'num', value: (t) => t.errors }, { label: 'refused', cls: 'num', value: (t) => t.refused },
        { label: 'error rate', cls: 'num', value: (t) => Math.round(t.error_rate * 100) + ' %' }, { label: 'p50 ms', cls: 'num', value: (t) => t.p50_ms },
        { label: 'p95 ms', cls: 'num', value: (t) => t.p95_ms }, { label: 'max ms', cls: 'num', value: (t) => t.max_ms },
        { label: 'cache / live', value: (t) => t.cache + ' / ' + t.live }, { label: 'codes', value: (t) => Object.entries(t.codes).map(([k, v]) => k + ':' + v).join(' ') },
      ], a.tools, 'No tool calls in the window.');
      const callCols = [
        { label: 'time', cls: 'nowrap', value: (c) => fmtTime(c.at) }, { label: 'tool', value: (c) => c.tool }, { label: 'group', value: (c) => c.tool_group },
        { label: 'caller', value: (c) => c.actor }, { label: 'sub', value: (c) => c.actor_sub }, { label: 'outcome', value: (c) => c.outcome },
        { label: 'code', value: (c) => c.code }, { label: 'ms', cls: 'num', value: (c) => c.ms }, { label: 'source', value: (c) => c.source },
        { label: 'request', value: (c) => requestChip(c.request_id) },
      ];
      table('calls-table', callCols, ev.events, 'No tool calls recorded yet.');
      table('slow-table', callCols, a.slowest, 'No tool calls in the window.');
      table('audit-table', [
        { label: 'id', cls: 'num', value: (r) => r.id }, { label: 'time', cls: 'nowrap', value: (r) => fmtTime(r.at) }, { label: 'actor', value: (r) => r.actor },
        { label: 'tool', value: (r) => r.tool }, { label: 'kind', value: (r) => r.kind }, { label: 'outcome', value: (r) => r.outcome },
        { label: 'code', value: (r) => r.code }, { label: 'ms', cls: 'num', value: (r) => r.ms }, { label: 'args digest', value: (r) => el('code', null, r.args_digest) },
        { label: 'ids', cls: 'wrap', value: (r) => (r.detail ? JSON.stringify(r.detail) : '') },
      ], a.audit, 'No audit rows.');
    } catch (e) { toast('Tool calls failed: ' + e.message); }
  }

  async function loadUpstream() {
    try {
      const [a, ev] = await Promise.all([api('/diagnose/api/activity'), api('/diagnose/api/events?type=upstream&limit=200')]);
      table('endpoint-stats', [
        { label: 'endpoint', value: (e) => el('code', null, e.endpoint) }, { label: 'calls', cls: 'num', value: (e) => e.calls },
        { label: 'failed', cls: 'num', value: (e) => e.failures }, { label: 'p95 ms', cls: 'num', value: (e) => e.p95_ms }, { label: 'max ms', cls: 'num', value: (e) => e.max_ms },
        { label: 'bytes', cls: 'num', value: (e) => e.bytes }, { label: 'outcomes', value: (e) => Object.entries(e.outcomes).map(([k, v]) => k + ':' + v).join(' ') },
      ], a.endpoints, 'No VMRay calls in the window.');
      table('upstream-table', [
        { label: 'time', cls: 'nowrap', value: (c) => fmtTime(c.at) }, { label: 'endpoint', value: (c) => el('code', null, c.endpoint) }, { label: 'status', cls: 'num', value: (c) => c.status },
        { label: 'outcome', value: (c) => c.outcome }, { label: 'ms', cls: 'num', value: (c) => c.ms }, { label: 'bytes', cls: 'num', value: (c) => c.bytes },
        { label: 'request', value: (c) => requestChip(c.request_id) },
      ], ev.events, 'No VMRay calls recorded yet.');
    } catch (e) { toast('VMRay calls failed: ' + e.message); }
  }

  async function loadAuth() {
    try {
      const r = await api('/diagnose/api/refusals');
      $('auth-window').textContent = '(last ' + r.window_hours + ' h)';
      table('refusal-codes', [
        { label: 'code', value: (c) => el('code', null, c.code) }, { label: 'count', cls: 'num', value: (c) => c.count }, { label: 'HTTP', value: (c) => c.statuses.join('/') },
        { label: 'users', cls: 'num', value: (c) => c.users }, { label: 'last', cls: 'nowrap', value: (c) => fmtTime(c.last_at) }, { label: 'meaning', cls: 'wrap', value: (c) => c.meaning },
        { label: 'fix', cls: 'wrap', value: (c) => c.fix },
      ], r.by_code, 'No refused requests in the window.');
      table('refusal-table', [
        { label: 'time', cls: 'nowrap', value: (c) => fmtTime(c.at) }, { label: 'HTTP', cls: 'num', value: (c) => c.status }, { label: 'code', value: (c) => el('code', null, c.code) },
        { label: 'user', value: (c) => (c.actor ? c.actor + (c.detail && c.detail.user_verified ? '' : ' (claimed, unverified)') : '') },
        { label: 'reason', cls: 'wrap', value: (c) => c.msg }, { label: 'request', value: (c) => requestChip(c.request_id) },
      ], r.recent, 'No refusals recorded.');
    } catch (e) { toast('Refusals failed: ' + e.message); }
  }

  let envRows = [];
  function renderEnv() {
    const all = $('env-defaults').checked;
    const rows = all ? envRows : envRows.filter((v) => v.state !== 'default');
    $('env-count').textContent = rows.length + ' of ' + envRows.length + ' variables' + (all ? '' : ' (the rest are at their default)');
    table('env-table', [
      { label: 'variable', value: (v) => el('code', null, v.name) }, { label: 'state', cls: 'nowrap', value: (v) => el('span', { class: 'badge ' + ({ missing: 'sev-error', error: 'sev-error', set: 'sev-info', 'secret-set': 'sev-ok', default: '' }[v.state] || '') }, v.state) },
      { label: 'note', cls: 'wrap', value: (v) => v.note },
    ], rows, 'Every variable is at its default.');
  }
  $('env-defaults').addEventListener('change', renderEnv);

  async function loadEnv() {
    try {
      envRows = (await api('/diagnose/api/env')).rows;
      renderEnv();
    } catch (e) { toast('Environment failed: ' + e.message); }
  }

  // ---------------------------------------------------------------- token explainer
  $('token-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    const out = clear($('token-result'));
    const token = $('token-input').value;
    if (!token.trim()) return;
    try {
      const r = await api('/diagnose/api/token/explain', {
        method: 'POST', headers: { 'Content-Type': 'application/json', Accept: 'application/json' },
        body: JSON.stringify({ token, verify: $('token-verify').checked }),
      });
      out.appendChild(el('h2', null, ['Verdict ', el('span', { class: 'pill sev-' + r.verdict }, r.verdict), ' ', el('span', { class: 'muted' }, 'shape ' + r.shape)]));
      const card = el('article', { class: 'card' });
      for (const f of r.checks) {
        card.appendChild(el('div', { class: 'finding' }, [sevBadge(f.severity), el('div', { class: 'title' }, f.title), f.detail ? el('div', { class: 'detail' }, f.detail) : null, f.fix && f.severity !== 'ok' ? el('div', { class: 'fix' }, f.fix) : null]));
      }
      out.appendChild(card);
      if (r.header || r.claims) {
        out.appendChild(el('h2', null, 'Decoded header and claims'));
        const dl = el('dl', { class: 'kv' });
        const add = (k, v) => { if (v === null || v === undefined) return; dl.appendChild(el('dt', null, k)); dl.appendChild(el('dd', null, Array.isArray(v) ? v.join(' ') : String(v))); };
        for (const [k, v] of Object.entries(r.header || {})) add('header.' + k, v);
        for (const [k, v] of Object.entries(r.claims || {})) add(k, v);
        out.appendChild(dl);
      }
      if (r.tool_groups && r.tool_groups.length) {
        out.appendChild(el('h2', null, 'Tool groups this caller would get'));
        const t = el('table', { id: 'token-groups' });
        out.appendChild(el('div', { class: 'scroll' }, t));
        table('token-groups', [{ label: 'group', value: (g) => g.group }, { label: 'available', value: (g) => (g.available ? 'yes' : 'no') }, { label: 'why', value: (g) => g.why }], r.tool_groups);
      }
    } catch (err) { toast('Explain failed: ' + err.message); }
  });
  $('token-clear').addEventListener('click', () => { $('token-input').value = ''; clear($('token-result')); });

  // ---------------------------------------------------------------- start
  showTab();
  void loadSummary(false).then(() => loadSummary(true));
})();
