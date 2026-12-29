/* Agentic Kali — ARTEX-style browser GUI (vanilla JS, no build step, no CDN). */
'use strict';

const $ = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = (s) => String(s ?? '').replace(/[&<>"']/g, (c) => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[c]));
const fmtNum = (n) => Number(n || 0).toLocaleString('en-US');
const fmtCtx = (n) => {
  n = Number(n || 0);
  if (!n) return '—';
  if (n >= 1000000) return (n / 1000000).toFixed(n % 1000000 ? 1 : 0) + 'M ctx';
  if (n >= 1000) return Math.round(n / 1000) + 'k ctx';
  return n + ' ctx';
};
const fmtTime = (ts) => {
  if (!ts) return '—';
  const d = new Date(ts * 1000);
  return d.toLocaleString([], {month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit'});
};
const fmtAgo = (ts) => {
  if (!ts) return '';
  const s = Math.max(0, Date.now() / 1000 - ts);
  if (s < 60) return 'just now';
  if (s < 3600) return Math.floor(s / 60) + 'm ago';
  if (s < 86400) return Math.floor(s / 3600) + 'h ago';
  return Math.floor(s / 86400) + 'd ago';
};
const sevBadge = (s) => `<span class="badge ${esc(String(s || 'info').toLowerCase())}">${esc(s || 'info')}</span>`;
const statusBadge = (s) => {
  let cls = 'neutral';
  const v = String(s || '').toLowerCase();
  if (['validated', 'completed', 'complete', 'done'].includes(v)) cls = 'validated';
  else if (['potential', 'pending', 'running'].includes(v)) cls = 'potential';
  else if (['failed', 'blocked', 'needs-review', 'error'].includes(v)) cls = 'failed';
  return `<span class="badge ${cls}">${esc(v === 'complete' ? 'completed' : (s || '—'))}</span>`;
};

const SLASH_COMMANDS = [
  ['/connect', 'Connect a Colab tunnel / Ollama / LM Studio / OpenAI-compatible server: <url> [name] [--api-key KEY]'],
  ['/disconnect', 'Remove a manually connected model server: <name>'],
  ['/models', 'Probe model servers & capabilities; /models <name> pins the preferred server'],
  ['/servers', 'Same as /models'],
  ['/effort', 'Set reasoning effort: off | low | medium | high | xhigh | max (Ctrl+Shift+E / Ctrl+Shift+Up/Down cycles)'],
  ['/thinking', 'Toggle thinking/reasoning: on | off'],
  ['/permission', 'Permission mode: ask | auto | full'],
  ['/searchproviders', 'List OpenCode websearch providers + connection status'],
  ['/searchprovider', 'Select websearch provider: <exa…|duckduckgo|random|false>'],
  ['/websearch', 'Search the web through the OpenCode provider system: <query>'],
  ['/webfetch', 'Fetch a URL as markdown/text/html: <url> [format]'],
  ['/scope', 'Show current authorized scope'],
  ['/tools', 'Show installed and missing security tools'],
  ['/report', 'Show the last assessment summary'],
  ['/compact', 'Compact the conversation into a summary'],
  ['/todo', 'Add a to-do: /todo <text> · /todo done <n> · /todo clear'],
  ['/todos', 'List session to-dos'],
  ['/session', 'Show current session info'],
  ['/help', 'Show all commands and examples'],
];

const S = {
  route: 'chat',
  sessionId: null,
  state: null,
  models: null,
  profiles: [],
  profileResults: {},
  profileTesting: '',
  sessions: [],
  assessments: [],
  selectedAssessment: '',
  assessmentDetail: null,
  findings: [],
  findingCounts: {},
  findingFilter: {sev: 'all', q: '', aid: ''},
  busy: false,
  running: {},
  queued: {},
  attachments: [],
  pendingSend: null,
  pendingKey: '',
  convSeq: 0,
  wsPath: '',
  wsFile: '',
  tools: null,
  portableTools: null,
  stats: null,
  planner: null,
  plannerList: [],
  traces: [],
  traffic: [],
  extensions: null,
  pending: null,
  soc: null,
  socIncident: null,
};

function handoffSuffix(res) {
  return (res && res.handoff && res.handoff.applied)
    ? ' · context auto-compacted/summarized for the new model (all agents)' : '';
}

function toast(msg, isError = false) {
  const el = $('#toast');
  el.textContent = msg;
  el.className = 'toast' + (isError ? ' error' : '');
  el.hidden = false;
  clearTimeout(toast._t);
  toast._t = setTimeout(() => { el.hidden = true; }, isError ? 5200 : 3000);
}

async function api(path, opts = {}) {
  const init = {method: opts.method || 'GET', headers: {'X-Requested-With': 'agentic-kali'}};
  if (opts.body !== undefined) {
    init.headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  let res;
  try {
    res = await fetch(path, init);
  } catch (e) {
    throw new Error('Cannot reach the local Agentic Kali server: ' + e.message);
  }
  const ct = res.headers.get('content-type') || '';
  let data = null;
  if (ct.includes('application/json')) {
    data = await res.json().catch(() => null);
  } else {
    data = await res.text().catch(() => '');
  }
  if (!res.ok) {
    const msg = data && typeof data === 'object' ? data.error : (typeof data === 'string' && data) || ('HTTP ' + res.status);
    throw new Error(msg || ('HTTP ' + res.status));
  }
  return data;
}

/* ------------------------------ markdown ------------------------------ */
/* Inline markdown. Input must already be HTML-escaped (esc()) so that the
   generated tags are the only markup in the output. */
function inlineMd(s) {
  // Code spans first: their content must not be re-processed for other inline
  // rules, so stash them out, apply the other rules, then restore.
  const spans = [];
  let work = String(s).replace(/`([^`]+)`/g, (_, code) => {
    spans.push(code);
    return `\u0000MDCODE${spans.length - 1}\u0000`;
  });
  work = work
    .replace(/!\[([^\]]*)\]\((https?:\/\/[^\s)]+)\)/g, '<img src="$2" alt="$1" loading="lazy">')
    .replace(/\[([^\]]+)\]\((https?:\/\/[^\s)]+)\)/g, '<a href="$2" target="_blank" rel="noopener noreferrer">$1</a>')
    .replace(/\[([^\]]+)\]\(([^)\s]+)\)/g, (m, label, url) => {
      // Allow only safe schemes/relative targets; anything else stays plain text
      // (blocks javascript:/data: link injection from model or page output).
      if (!/^(?:https?:\/\/|mailto:|#|\/(?!\/))/i.test(url)) return label;
      return `<a href="${url}" target="_blank" rel="noopener noreferrer">${label}</a>`;
    })
    .replace(/\*\*\*([^*]+)\*\*\*/g, '<strong><em>$1</em></strong>')
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/__([^_]+)__/g, '<strong>$1</strong>')
    .replace(/~~([^~]+)~~/g, '<del>$1</del>')
    .replace(/(^|[^*])\*([^*\n]+)\*/g, '$1<em>$2</em>')
    .replace(/(^|[^_\w])_([^_\n]+)_(?![_\w])/g, '$1<em>$2</em>')
    .replace(/(^|[\s(])(https?:\/\/[^\s<)]+)/g, '$1<a href="$2" target="_blank" rel="noopener noreferrer">$2</a>');
  return work.replace(/\u0000MDCODE(\d+)\u0000/g, (_, i) => `<code>${spans[Number(i)]}</code>`);
}

/* Split a table row on unescaped pipes and trim the cell padding. */
function splitRow(line) {
  let s = line.trim();
  s = s.replace(/^\|/, '').replace(/\|$/, '');
  const cells = [];
  let cur = '';
  let inCode = false;
  for (let i = 0; i < s.length; i++) {
    const ch = s[i];
    if (ch === '\\' && s[i + 1] === '|') { cur += '|'; i++; continue; }
    if (ch === '`') inCode = !inCode;
    if (ch === '|' && !inCode) { cells.push(cur.trim()); cur = ''; continue; }
    cur += ch;
  }
  cells.push(cur.trim());
  return cells;
}

/* True when the line is a table delimiter row: | --- | :--: | --- | */
function isTableSep(line) {
  return /^\s*\|?\s*:?-{1,}:?\s*(\|\s*:?-{1,}:?\s*)*\|?\s*$/.test(line)
    && line.includes('-') && line.includes('|');
}

function alignOf(cell) {
  const c = cell.trim();
  if (/^:.*:$/.test(c)) return 'center';
  if (/:$/.test(c)) return 'right';
  if (/^:/.test(c)) return 'left';
  return '';
}

function renderTable(rows, aligns) {
  if (!rows.length) return '';
  const head = rows[0];
  const body = rows.slice(1);
  const al = (i) => (aligns[i] ? ` style="text-align:${aligns[i]}"` : '');
  let html = '<div class="md-table-wrap"><table><thead><tr>';
  // Cells come from the raw line, so escape them before inline processing —
  // otherwise HTML inside a markdown table would be injected verbatim.
  head.forEach((c, i) => { html += `<th${al(i)}>${inlineMd(esc(c))}</th>`; });
  html += '</tr></thead><tbody>';
  body.forEach((r) => {
    html += '<tr>';
    for (let i = 0; i < head.length; i++) {
      html += `<td${al(i)}>${inlineMd(esc(r[i] == null ? '' : r[i]))}</td>`;
    }
    html += '</tr>';
  });
  html += '</tbody></table></div>';
  return html;
}

/* Render a block of markdown (no fenced code) to HTML. */
function renderMdChunk(chunk) {
  const lines = String(chunk).split('\n');
  let html = '';
  let list = null;      // 'ul' | 'ol'
  let listDepth = 0;
  let itemOpen = false; // a <li> is currently open (closed lazily)
  let para = null;      // buffered paragraph lines
  let quote = null;     // buffered blockquote lines
  const closeItem = () => { if (itemOpen) { html += '</li>'; itemOpen = false; } };
  const flushList = () => {
    while (listDepth > 0) { closeItem(); html += `</${list}>`; listDepth--; }
    list = null; itemOpen = false;
  };
  const flushPara = () => {
    if (para) { html += `<p>${inlineMd(para.join('<br>'))}</p>`; para = null; }
  };
  const flushQuote = () => {
    if (quote) { html += `<blockquote>${renderMdChunk(quote.join('\n'))}</blockquote>`; quote = null; }
  };
  const flushAll = () => { flushPara(); flushQuote(); flushList(); };

  const openList = (kind, depth) => {
    while (listDepth > depth) { closeItem(); html += `</${list}>`; listDepth--; }
    while (listDepth < depth) {
      html += `<${kind}>`;
      listDepth++;
      list = kind;
    }
    if (list !== kind) { closeItem(); html += `</${list}>`; html += `<${kind}>`; list = kind; }
  };
  const addItem = (inner) => {
    closeItem();
    html += `<li>${inner}`;
    itemOpen = true;
  };

  for (let i = 0; i < lines.length; i++) {
    const raw = lines[i];
    const line = esc(raw);

    if (/^\s*$/.test(raw)) { flushAll(); continue; }

    // Setext heading: a paragraph line followed by === or --- underline.
    if (/^\s*(?:={2,}|-{2,})\s*$/.test(raw) && para && para.length === 1
        && !/^\s*\|/.test(raw)) {
      const t = para[0];
      flushList(); flushQuote();
      const lvl = raw.trim().startsWith('=') ? 1 : 2;
      html += `<h${lvl}>${inlineMd(t)}</h${lvl}>`;
      para = null;
      continue;
    }

    // Horizontal rule: ---, ***, ___
    if (/^\s*(?:-{3,}|\*{3,}|_{3,})\s*$/.test(raw) && !/^\s*\|/.test(raw)) {
      flushAll();
      html += '<hr>';
      continue;
    }

    // Table: a header row followed by a delimiter row. Models often emit blank
    // lines between the two, so skip over them when looking for the separator.
    if (line.includes('|')) {
      let sep = -1;
      for (let j = i + 1; j < lines.length && j <= i + 3; j++) {
        if (/^\s*$/.test(lines[j])) continue;
        if (isTableSep(lines[j])) { sep = j; }
        break;
      }
      if (sep > 0) {
        flushAll();
        const head = splitRow(raw);
        const aligns = splitRow(lines[sep]).map(alignOf);
        i = sep + 1;
        const rows = [];
        // Body rows may also be separated by blank lines; keep scanning while the
        // next non-blank line is still a table row.
        while (i < lines.length) {
          if (/^\s*$/.test(lines[i])) {
            // Look ahead: a blank line only ends the table if no further row follows.
            let k = i;
            while (k < lines.length && /^\s*$/.test(lines[k])) k++;
            if (k >= lines.length) break;
            const cand = lines[k];
            if (!cand.includes('|') || isTableSep(cand)) break;
            // A blank line followed by a header + separator starts a *new* table:
            // stop here so the next iteration renders it with its own alignment.
            let m = k + 1;
            while (m < lines.length && /^\s*$/.test(lines[m])) m++;
            if (m < lines.length && isTableSep(lines[m])) break;
            i = k;
            continue;
          }
          if (!lines[i].includes('|') || isTableSep(lines[i])) break;
          rows.push(splitRow(lines[i]));
          i++;
        }
        i--;
        html += renderTable([head, ...rows], aligns);
        continue;
      }
    }

    // Blockquote
    if (/^\s*&gt;\s?/.test(line) || /^\s*>\s?/.test(raw)) {
      flushPara(); flushList();
      const q = raw.replace(/^\s*>\s?/, '');
      (quote = quote || []).push(q);
      continue;
    }

    // ATX heading
    let m;
    if ((m = line.match(/^(#{1,6})\s+(.*?)\s*#*\s*$/))) {
      flushAll();
      const lvl = Math.min(6, m[1].length);
      html += `<h${lvl}>${inlineMd(m[2])}</h${lvl}>`;
      continue;
    }

    // Task list item (- [ ] / - [x])
    if ((m = line.match(/^(\s*)[-*•]\s+\[([ xX])\]\s+(.*)$/))) {
      flushPara(); flushQuote();
      const depth = Math.floor(m[1].replace(/\t/g, '  ').length / 2) + 1;
      openList('ul', depth);
      const checked = m[2].toLowerCase() === 'x';
      addItem(`<span class="md-task"><input type="checkbox" disabled${checked ? ' checked' : ''}> ${inlineMd(m[3])}</span>`);
      continue;
    }

    // Bulleted list
    if ((m = line.match(/^(\s*)[-*•]\s+(.*)$/))) {
      flushPara(); flushQuote();
      const indent = m[1].replace(/\t/g, '  ').length;
      const depth = Math.floor(indent / 2) + 1;
      openList('ul', depth);
      addItem(inlineMd(m[2]));
      continue;
    }

    // Ordered list
    if ((m = line.match(/^(\s*)(\d+)[.)]\s+(.*)$/))) {
      flushPara(); flushQuote();
      const indent = m[1].replace(/\t/g, '  ').length;
      const depth = Math.floor(indent / 2) + 1;
      openList('ol', depth);
      addItem(inlineMd(m[3]));
      continue;
    }

    // Indented continuation of the current list item (2+ spaces, no new marker)
    if (itemOpen && /^\s{2,}\S/.test(raw) && !/^\s*(?:[-*•]|\d+[.)])\s/.test(raw)) {
      html += ` ${inlineMd(raw.trim())}`;
      continue;
    }

    // Plain paragraph line
    flushList(); flushQuote();
    (para = para || []).push(line);
  }
  flushAll();
  return html;
}

function renderMarkdown(text) {
  const parts = String(text ?? '').replace(/\r\n?/g, '\n').split(/```/);
  let out = '';
  for (let i = 0; i < parts.length; i++) {
    if (i % 2 === 1) {
      // Fenced code block. The language tag may sit on the same line as the
      // opening fence (```php) or on its own line.
      const block = parts[i];
      const nl = block.indexOf('\n');
      let lang = '';
      let code = block;
      if (nl >= 0) {
        const first = block.slice(0, nl).trim();
        if (/^[a-zA-Z0-9_+#.-]*$/.test(first)) {
          lang = first;
          code = block.slice(nl + 1);
        }
      }
      code = code.replace(/\n$/, '');
      const label = lang ? `<span class="md-code-lang">${esc(lang)}</span>` : '';
      out += `<div class="md-code">${label}<pre><code>${esc(code)}</code></pre>`
        + `<button type="button" class="md-copy" title="Copy code">Copy</button></div>`;
    } else {
      out += renderMdChunk(parts[i]);
    }
  }
  return out;
}

/* ------------------------------ sidebar / state ------------------------------ */
function renderSidebar() {
  const models = S.models || (S.state && S.state.models);
  if (models) {
    const providers = models.providers || [];
    const active = providers.find((p) => p.name === models.active_profile);
    const pref = providers.find((p) => p.name === models.preferred)
      || active
      || providers.find((p) => p.reachable && p.name !== 'mock')
      || providers.find((p) => p.reachable) || providers[0];
    if (pref) {
      const dot = $('#side-dot');
      dot.className = 'dot ' + (pref.reachable ? 'online' : 'offline');
      $('#side-model').textContent = pref.name + (pref.preferred ? ' ★' : '') + (pref.active_profile ? ' · active' : '');
      $('#side-model-sub').textContent = (pref.model || 'no model') + (pref.reachable ? '' : ' · offline');
    }
  }
  const assessments = (S.state && S.state.assessments) || S.assessments || [];
  const totalFindings = assessments.reduce((a, x) => a + Number(x.findings || 0), 0);
  $('#nav-task-count').textContent = assessments.length ? String(assessments.length) : '';
  $('#nav-finding-count').textContent = totalFindings ? String(totalFindings) : '';
}

function renderSelectors() {
  const models = S.models || (S.state && S.state.models);
  if (!models) return;
  const selModel = $('#sel-model');
  if (selModel) {
    const providers = models.providers || [];
    selModel.innerHTML = providers.map((p) =>
      `<option value="${esc(p.name)}">${esc(p.name)}${p.reachable ? '' : ' (offline)'}</option>`).join('');
    if (providers.some((p) => p.name === models.preferred)) selModel.value = models.preferred;
  }
  const selEffort = $('#sel-effort');
  if (selEffort) {
    const options = models.effort_options || ['off', 'low', 'medium', 'high', 'xhigh', 'max'];
    selEffort.innerHTML = options.map((e) => `<option value="${esc(e)}">${esc(e)}${e === 'max' ? ' (max)' : ''}</option>`).join('');
    selEffort.value = models.effort_override || models.effort || models.default_effort || 'xhigh';
  }
  const selPerm = $('#sel-permission');
  if (selPerm) {
    const perm = (S.state && S.state.permission) || models.permission || 'auto';
    selPerm.value = perm;
  }
}

async function applyEffortTier(value, opts = {}) {
  try {
    const res = await api('/api/effort', {method: 'POST', body: {effort: value}});
    const eff = (res && res.effort) || value;
    if (S.models) { S.models.effort = eff; S.models.effort_override = eff; }
    if (S.state) S.state.effort = eff;
    const sel = $('#sel-effort'); if (sel) sel.value = eff;
    const me = $('#models-effort'); if (me) me.value = eff;
    if (!opts.silent) toast('Reasoning effort → ' + eff + ' (main + all sub-agents)');
    if (S.route === 'models') renderModelsPage();
  } catch (e) { toast(e.message, true); }
}

async function cycleEffortTier(step = 1) {
  const models = S.models || (S.state && S.state.models) || {};
  const options = models.effort_options || ['off', 'low', 'medium', 'high', 'xhigh', 'max'];
  const cur = models.effort_override || models.effort || models.default_effort || options[options.length - 1] || 'xhigh';
  let idx = options.indexOf(cur);
  if (idx < 0) idx = step > 0 ? -1 : 0;
  const next = options[(idx + step + options.length) % options.length];
  await applyEffortTier(next);
}
window.cycleEffortTier = cycleEffortTier;

function renderConvList() {
  const list = $('#conv-list');
  if (!list) return;
  const sessions = S.sessions || [];
  $('#conv-count').textContent = sessions.length ? `${sessions.length} total` : '0 total';
  if (!sessions.length) {
    list.innerHTML = '<div class="conv-empty">No conversations yet. Type a message to start one.</div>';
    return;
  }
  list.innerHTML = sessions.map((s) => {
    const running = (S.running || {})[s.id];
    return `
    <div class="conv-item ${s.id === S.sessionId ? 'active' : ''}" data-id="${esc(s.id)}">
      <div class="ci-title">${esc(s.title || 'New session')}</div>
      <div class="ci-meta"><span>${esc(fmtAgo(s.updated))}</span><span>·</span><span>${s.messages || 0} msg</span>${running && !running.finished ? '<span>·</span><span class="ci-working">● working…</span>' : ''}</div>
    </div>`;
  }).join('');
}

function scrollChat() {
  const el = $('#chat-scroll');
  if (el) el.scrollTop = el.scrollHeight;
}

function autoGrow() {
  const ta = $('#chat-input');
  if (!ta) return;
  ta.style.height = 'auto';
  ta.style.height = Math.min(160, ta.scrollHeight) + 'px';
}

function updateEmptyState() {
  const has = $$('#messages .msg-row').length > 0;
  const empty = $('#chat-empty');
  if (empty) empty.style.display = has ? 'none' : '';
}

function renderTodos(todos) {
  const el = $('#todos-panel');
  if (!el) return;
  const list = Array.isArray(todos) ? todos : [];
  if (!list.length) { el.hidden = true; el.innerHTML = ''; return; }
  el.hidden = false;
  el.innerHTML = `<div class="td-head">To-dos (${list.filter((t) => t.done).length}/${list.length})</div>` +
    list.map((t) => `<div class="td-item ${t.done ? 'done' : ''}"><span>${t.done ? '☑' : '☐'}</span><span>${esc(t.text || '')}</span></div>`).join('');
}

function currentConvKey() {
  if (S.sessionId) return S.sessionId;
  if (!S.pendingKey) S.pendingKey = 'new-' + (++S.convSeq);
  return S.pendingKey;
}

function detachRunningRefs() {
  Object.values(S.running || {}).forEach((j) => { if (j) j.refs = null; });
}

function cancelAllJobs() {
  Object.values(S.running || {}).forEach((j) => {
    if (j) { j.finished = true; if (j.timer) clearTimeout(j.timer); }
  });
  S.running = {};
}

function newConversation() {
  detachRunningRefs();
  S.sessionId = null;
  S.pendingKey = 'new-' + (++S.convSeq);
  const msgs = $('#messages');
  if (msgs) msgs.innerHTML = '';
  const qr = $('#quick-replies');
  if (qr) { qr.hidden = true; qr.innerHTML = ''; }
  hideSlashPopup();
  S.attachments = [];
  renderAttachBar();
  renderQueuedBar();
  renderTodos([]);
  updateEmptyState();
  renderConvList();
  const perm = $('#sel-permission');
  if (perm && S.state) perm.value = S.state.permission || 'auto';
  const ta = $('#chat-input');
  if (ta) { ta.value = ''; autoGrow(); ta.focus(); }
  setBusy(false);
  scrollChat();
}

function setBusy(busy) {
  S.busy = busy;
  const btn = $('#btn-send');
  if (btn) {
    btn.disabled = false;  // keep send enabled while working: queue / interrupt / edit / delete
    btn.title = busy
      ? 'Send (Enter) — agent working: choose 1) queue 2) interrupt now 3) edit/delete'
      : 'Send (Enter)';
  }
  const st = $('#composer-status');
  if (st) st.textContent = busy
    ? '◌ Agent working… you can queue, interrupt, edit or delete your next message'
    : ((S.attachments && S.attachments.length) ? `📎 ${S.attachments.length} file(s) attached` : '● Ready');
}

function messageRow(role, content, metaText = '') {
  const row = document.createElement('div');
  row.className = 'msg-row ' + role;
  if (role === 'user') {
    row.innerHTML = `<div class="msg-bubble">${esc(content)}</div><div class="msg-meta">${esc(metaText || fmtTime(Date.now() / 1000))}</div>`;
  } else {
    row.innerHTML = `<div class="msg-avatar">CA</div><div class="msg-main"><div class="msg-card">${renderMarkdown(content)}</div>
      <div class="msg-meta">${esc(metaText || ('Cyber Agent · ' + fmtTime(Date.now() / 1000)))}</div></div>`;
  }
  return row;
}

function addAttachmentPills(row, attachments = []) {
  const bubble = row && row.querySelector('.msg-bubble');
  if (!bubble || !attachments || !attachments.length) return;
  const pills = document.createElement('div');
  pills.className = 'msg-attachments';
  pills.innerHTML = attachments.map((a) =>
    `<span class="att-pill">📎 ${esc(a.name)} <span class="muted">${esc(fmtBytes(a.size || 0))}</span></span>`).join('');
  bubble.appendChild(pills);
}

// Stored user messages embed attachments as "\n\n[Attached file: name (N bytes) ...]".
// Show only the typed text plus compact attachment pills after a reload.
function parseStoredUserMessage(content) {
  const raw = String(content || '');
  const marker = '\n\n[Attached file:';
  const idx = raw.indexOf(marker);
  if (idx < 0) return {text: raw, attachments: []};
  const text = raw.slice(0, idx);
  const rest = raw.slice(idx + 2);
  const attachments = [];
  const re = /\[Attached file: (.+?) \((\d+) bytes\)/g;
  let m;
  while ((m = re.exec(rest)) !== null) attachments.push({name: m[1], size: Number(m[2] || 0)});
  return {text: text || 'Analyze the attached file(s).', attachments};
}

function appendUser(text, attachments = []) {
  const empty = $('#chat-empty');
  if (empty) empty.style.display = 'none';
  const row = messageRow('user', text, fmtTime(Date.now() / 1000));
  addAttachmentPills(row, attachments);
  $('#messages').appendChild(row);
  scrollChat();
}

function appendPending() {
  const row = document.createElement('div');
  row.className = 'msg-row assistant';
  row.innerHTML = `
    <div class="msg-avatar">CA</div>
    <div class="msg-main">
      <div class="msg-card">
        <div class="events-box">
          <div class="events-head"><span class="spinner"></span><span class="ev-title">Agent working…</span></div>
          <div class="events-list act-list"></div>
        </div>
        <div class="answer"></div>
      </div>
      <div class="msg-meta">Thinking, planning and running tools…</div>
    </div>`;
  $('#messages').appendChild(row);
  scrollChat();
  return {
    row,
    card: row.querySelector('.msg-card'),
    eventsBox: row.querySelector('.events-box'),
    evTitle: row.querySelector('.ev-title'),
    evList: row.querySelector('.events-list'),
    spinner: row.querySelector('.spinner'),
    answer: row.querySelector('.answer'),
    meta: row.querySelector('.msg-meta'),
  };
}

const ACT_ICONS = {
  reasoning: '🧠', tool: '🔧', result: '📤', action: '⚙', event: '▸', error: '⚠', message: '💬',
};

function normalizeActivity(events, activity) {
  // Prefer structured activity records (kind/title/detail); fall back to legacy lines.
  if (Array.isArray(activity) && activity.length) {
    return activity.map((a) => ({
      kind: (a && a.kind) || 'event',
      title: (a && a.title) || 'Activity',
      detail: String((a && a.detail) || ''),
    })).filter((a) => a.title || a.detail);
  }
  return (events || []).map((e) => {
    const s = String(e).replace(/^\s*[·•]\s*/, '').trim();
    if (!s) return null;
    const tm = s.match(/^tool\s+(\S+)\s*(.*)$/i);
    if (tm) return {kind: 'tool', title: 'Tool call: ' + tm[1], detail: tm[2] || ''};
    if (/^compacted\s+/i.test(s)) return {kind: 'action', title: 'Compacting conversation', detail: s};
    return {kind: 'event', title: s, detail: ''};
  }).filter(Boolean);
}

function renderActivityList(listEl, items, openSet) {
  if (!listEl) return;
  const open = openSet || new Set();
  listEl._openSet = open;
  listEl.innerHTML = items.map((a, i) => {
    const kind = a.kind || 'event';
    const detail = String(a.detail || '').trim();
    const isOpen = open.has(i);
    const icon = ACT_ICONS[kind] || '•';
    const preview = detail ? detail.replace(/\s+/g, ' ').slice(0, 140) : '';
    return `<div class="act-group act-${esc(kind)}">
      <div class="act-head">
        ${detail
          ? `<button class="act-toggle" type="button" data-act-toggle="${i}" aria-expanded="${isOpen}" title="${isOpen ? 'Collapse' : 'Expand'}">${isOpen ? '−' : '+'}</button>`
          : '<span class="act-bullet">·</span>'}
        <span class="act-icon">${icon}</span>
        <span class="act-title">${esc(a.title || kind)}</span>
        ${preview ? `<span class="act-preview">${esc(preview)}</span>` : ''}
      </div>
      ${detail ? `<pre class="act-body" ${isOpen ? '' : 'hidden'}>${esc(detail)}</pre>` : ''}
    </div>`;
  }).join('');
}

function bindActivityToggles() {
  const msgs = $('#messages');
  if (!msgs) return;
  msgs.addEventListener('click', (ev) => {
    const btn = ev.target.closest('.act-toggle');
    if (!btn) return;
    const group = btn.closest('.act-group');
    const list = btn.closest('.act-list');
    const body = group && group.querySelector('.act-body');
    if (!group || !body) return;
    const willOpen = body.hidden;
    body.hidden = !willOpen;
    btn.textContent = willOpen ? '−' : '+';
    btn.setAttribute('aria-expanded', willOpen ? 'true' : 'false');
    btn.title = willOpen ? 'Collapse' : 'Expand';
    const idx = Number(btn.dataset.actToggle);
    if (list && list._openSet) {
      if (willOpen) list._openSet.add(idx); else list._openSet.delete(idx);
    }
  });
}

function renderJobEvents(refs, events, activity) {
  if (!refs || !refs.evList) return;
  const items = normalizeActivity(events, activity);
  if (!items.length) return;
  refs.evTitle.textContent = `Agent working… (${items.length} step${items.length === 1 ? '' : 's'})`;
  renderActivityList(refs.evList, items, refs.openActs || (refs.openActs = new Set()));
  refs.evList.scrollTop = refs.evList.scrollHeight;
  scrollChat();
}

function finishAssistant(refs, reply, {error = false, meta = '', events = [], activity = [], actionsHtml = '', busySeconds = 0} = {}) {
  if (!refs) return;
  refs.spinner.remove();
  if (refs.eventsBox) {
    const items = normalizeActivity(events, activity);
    if (items.length && !error) {
      const box = document.createElement('div');
      box.className = 'events-box';
      box.innerHTML = `<div class="events-head">Agent activity (${items.length} step${items.length === 1 ? '' : 's'})</div>
        <div class="events-list act-list"></div>`;
      refs.eventsBox.replaceWith(box);
      renderActivityList(box.querySelector('.act-list'), items, refs.openActs || new Set());
    } else {
      refs.eventsBox.remove();
    }
  }
  if (error) {
    refs.card.classList.add('error');
    refs.answer.innerHTML = `<b>Something went wrong.</b><br>${esc(reply)}`;
  } else {
    refs.answer.innerHTML = renderMarkdown(reply);
    if (actionsHtml) {
      const actions = document.createElement('div');
      actions.className = 'msg-actions';
      actions.innerHTML = actionsHtml;
      refs.answer.appendChild(actions);
    }
  }
  refs.meta.textContent = meta || (`Cyber Agent · ${fmtTime(Date.now() / 1000)}` + (busySeconds ? ` · ${busySeconds.toFixed(1)}s` : ''));
  scrollChat();
}

function setQuickReplies(items) {
  const qr = $('#quick-replies');
  if (!qr) return;
  if (!items || !items.length) { qr.hidden = true; qr.innerHTML = ''; return; }
  qr.hidden = false;
  qr.innerHTML = items.map((it, i) => `<button class="quick-btn ${it.secondary ? 'secondary' : ''}" data-q="${i}">${esc(it.label)}</button>`).join('');
  qr._items = items;
}

async function refreshSessions() {
  try {
    const data = await api('/api/sessions');
    S.sessions = data.sessions || [];
    if (S.state) S.state.sessions = S.sessions;
    renderConvList();
    if (S.route === 'sessions') renderSessionsPage();
  } catch (e) { /* non-fatal */ }
}

async function openSession(sid, silent = false) {
  let d;
  try {
    d = await api('/api/sessions/' + encodeURIComponent(sid));
  } catch (e) {
    if (!silent) toast(e.message, true);
    return;
  }
  // Switching conversations never stops a running agent turn: its job keeps
  // polling in the background and its pending card is re-attached here.
  detachRunningRefs();
  S.sessionId = sid;
  S.pendingKey = '';
  const msgs = $('#messages');
  msgs.innerHTML = '';
  const list = d.messages || [];
  list.forEach((m, idx) => {
    if (m.role === 'user') {
      const parsed = parseStoredUserMessage(m.content);
      const row = messageRow('user', parsed.text, fmtTime(m.created));
      addAttachmentPills(row, parsed.attachments);
      msgs.appendChild(row);
    } else {
      const row = messageRow('assistant', m.content, 'Cyber Agent · ' + fmtTime(m.created));
      if (idx === list.length - 1 && d.last_assessment_id) {
        const actions = document.createElement('div');
        actions.className = 'msg-actions';
        const nf = d.finding_count != null ? ` (${d.finding_count})` : '';
        actions.innerHTML = `<button class="btn btn-sm" data-open-findings="${esc(d.last_assessment_id)}">View findings${esc(nf)}</button>
          <button class="btn btn-sm" data-open-report="${esc(d.last_assessment_id)}">Open report ↗</button>
          <button class="btn btn-sm" data-open-tasks="${esc(d.last_assessment_id)}">Task timeline</button>`;
        row.querySelector('.msg-main').appendChild(actions);
      }
      msgs.appendChild(row);
    }
  });
  if (d.permission && ['ask', 'auto', 'full'].includes(d.permission)) {
    const sel = $('#sel-permission');
    if (sel) sel.value = d.permission;
    if (S.state) S.state.permission = d.permission;
  }
  const job = (S.running || {})[sid];
  let running = false;
  if (job && !job.finished) {
    // If the turn already landed in the DB (job finishing between polls), don't
    // duplicate it — just wait for the poll to finalize and refresh the view.
    const persisted = list.some((m) => m.role === 'assistant'
      && Number(m.created || 0) >= Number(job.started || 0) - 1);
    if (!persisted) {
      if (job.userText) appendUser(job.userText);
      job.refs = appendPending();
      if ((job.events && job.events.length) || (job.activity && job.activity.length)) renderJobEvents(job.refs, job.events, job.activity);
      running = true;
    }
  }
  updateEmptyState();
  renderTodos(d.todos || []);
  renderConvList();
  setQuickReplies([]);
  S.attachments = [];
  renderAttachBar();
  renderQueuedBar();
  setBusy(running);
  if (!running && (S.queued[sid] || []).length) setTimeout(() => maybeSendQueued(sid), 250);
  scrollChat();
  const ta = $('#chat-input');
  if (ta && !silent) ta.focus();
}

async function finalizeDone(j, job) {
  const reply = j.reply || '';
  const started = job.started;
  const secs = ((j.finished || Date.now() / 1000) - started);
  const sid = j.session_id || job.sessionId || '';
  const onThisConversation = currentConvKey() === job.key;
  const visible = !!job.refs && onThisConversation;
  if (visible) {
    finishAssistant(job.refs, reply, {meta: `Cyber Agent · ${fmtTime(Date.now() / 1000)} · ${secs.toFixed(1)}s`, events: j.events || [], activity: j.activity || []});
    if (job.key !== sid && sid) { S.sessionId = sid; S.pendingKey = ''; }
    const aid = j.assessment_id || '';
    if (aid && (reply.startsWith('Done. Assessment') || reply.includes('finding(s)'))) {
      const actions = document.createElement('div');
      actions.className = 'msg-actions';
      actions.innerHTML = `<button class="btn btn-sm" data-open-findings="${esc(aid)}">View findings (${esc(aid)})</button>
        <button class="btn btn-sm" data-open-report="${esc(aid)}">Open report ↗</button>
        <button class="btn btn-sm" data-open-tasks="${esc(aid)}">Task timeline</button>`;
      job.refs.answer.appendChild(actions);
    }
    if (reply.startsWith('Before I scan ')) {
      setQuickReplies([
        {label: "✓ I'm authorized — scan it", send: 'yes'},
        {label: 'Cancel', secondary: true, send: ''},
      ]);
    } else if (reply.includes("Permission mode is 'ask'")) {
      setQuickReplies([
        {label: '✓ Yes, proceed', send: 'yes'},
        {label: 'Cancel', secondary: true, send: ''},
      ]);
    } else if (aid || (S.sessionId && reply.match(/finding/i))) {
      setQuickReplies([
        {label: 'Explain the top finding', send: 'Explain the top finding in simple terms'},
        {label: 'How do I exploit it? (authorized lab)', send: 'How can I exploit the top finding in this authorized lab?'},
        {label: 'How do I fix it?', send: 'How do I fix the top finding?'},
        {label: 'Give me the report', send: 'what did you find?', secondary: true},
      ]);
    } else {
      setQuickReplies([]);
    }
    setBusy(false);
    scrollChat();
  } else if (onThisConversation) {
    if (job.key !== sid && sid) { S.sessionId = sid; S.pendingKey = ''; }
    setBusy(false);
  }
  const wasCurrent = S.running[job.key] === job;
  if (wasCurrent) {
    delete S.running[job.key];
    if (job.key !== sid && sid) migrateQueued(job.key, sid);
    if (onThisConversation) setBusy(false);
    renderQueuedBar();
    if (onThisConversation) {
      const qkey = S.sessionId || job.key;
      setTimeout(() => maybeSendQueued(qkey), 220);
    }
  }
  refreshSessions();
  if (onThisConversation) {
    try {
      const st = await api('/api/state' + (S.sessionId ? '?session_id=' + encodeURIComponent(S.sessionId) : ''));
      S.state = st; S.models = st.models; S.assessments = st.assessments || [];
      renderSidebar(); renderBadges(); renderTodos(st.todos || []);
    } catch (e) { /* ignore */ }
    renderSelectors();
    if (S.route === 'models') renderModelsPage();
  } else {
    try {
      const st = await api('/api/state');
      S.state = st; S.models = st.models; S.assessments = st.assessments || [];
      renderSidebar(); renderBadges();
    } catch (e) { /* ignore */ }
    toast('Agent turn finished in the background — reply saved');
  }
}

function finalizeJobError(job, message) {
  const secs = ((Date.now() / 1000) - job.started);
  const onThisConversation = currentConvKey() === job.key;
  const visible = !!job.refs && onThisConversation;
  if (visible) {
    finishAssistant(job.refs, message || 'Unknown error', {error: true, meta: `Error · ${secs.toFixed(1)}s`, busySeconds: secs});
    setQuickReplies([]);
  }
  const wasCurrent = S.running[job.key] === job;
  if (wasCurrent) {
    delete S.running[job.key];
    if (onThisConversation) setBusy(false);
    renderQueuedBar();
    if (onThisConversation) setTimeout(() => maybeSendQueued(S.sessionId || job.key), 220);
  }
  toast(message || 'Agent job failed', true);
}

function finalizeInterrupted(job, message, opts = {}) {
  const secs = ((Date.now() / 1000) - job.started);
  if (job.refs && currentConvKey() === job.key) {
    finishAssistant(job.refs, message || '⏹ Interrupted by user.', {meta: `⏹ Interrupted · ${secs.toFixed(1)}s`});
  }
  const wasCurrent = S.running[job.key] === job;
  if (wasCurrent) {
    delete S.running[job.key];
    if (currentConvKey() === job.key) setBusy(false);
    renderQueuedBar();
    if (!opts.skipQueue && currentConvKey() === job.key) {
      setTimeout(() => maybeSendQueued(S.sessionId || job.key), 150);
    }
  }
}

function pollJob(job) {
  const tick = async () => {
    if (!job || job.finished) return;
    let j;
    try {
      j = await api('/api/jobs/' + encodeURIComponent(job.jobId));
    } catch (e) {
      job.finished = true;
      finalizeJobError(job, e.message);
      return;
    }
    job.events = j.events || job.events || [];
    job.activity = j.activity || job.activity || [];
    if (job.refs && currentConvKey() === job.key) renderJobEvents(job.refs, job.events, job.activity);
    if (j.status === 'running') {
      job.timer = setTimeout(tick, 420);
      return;
    }
    job.finished = true;
    if (j.status === 'done') await finalizeDone(j, job);
    else if (j.status === 'cancelled') finalizeInterrupted(job, j.error || 'Interrupted by user');
    else finalizeJobError(job, j.error || 'Unknown error');
  };
  job.timer = setTimeout(tick, 120);
}

function hideSlashPopup() {
  const el = $('#slash-popup');
  if (el) { el.hidden = true; el.innerHTML = ''; }
  S._slashMatches = [];
}

function renderSlashPopup() {
  const el = $('#slash-popup');
  const ta = $('#chat-input');
  if (!el || !ta) return;
  const v = ta.value || '';
  if (!v.startsWith('/') || /\s/.test(v)) { hideSlashPopup(); return; }
  const matches = SLASH_COMMANDS.filter(([cmd]) => cmd.startsWith(v.toLowerCase()));
  if (!matches.length) { hideSlashPopup(); return; }
  S._slashMatches = matches;
  el.innerHTML = matches.map(([cmd, desc]) =>
    `<div class="slash-item" data-cmd="${esc(cmd)}"><code>${esc(cmd)}</code><span>${esc(desc)}</span></div>`).join('');
  el.hidden = false;
}

function applySlashCommand(cmd) {
  const ta = $('#chat-input');
  if (!ta) return;
  ta.value = cmd === '/help' ? '/help' : cmd + ' ';
  hideSlashPopup();
  ta.focus();
  autoGrow();
  if (cmd === '/help') sendMessage('/help');
}

/* ------------------------------ attachments ------------------------------ */
const MAX_ATTACH_FILES = 8;
const MAX_ATTACH_BYTES = 8 * 1024 * 1024;

function fmtBytes(n) {
  n = Number(n || 0);
  if (n >= 1048576) return (n / 1048576).toFixed(1) + ' MB';
  if (n >= 1024) return Math.round(n / 1024) + ' KB';
  return n + ' B';
}

function fileToAttachment(file) {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve({
      name: file.name || 'file',
      size: file.size || 0,
      type: file.type || '',
      data: String(reader.result || ''),
    });
    reader.onerror = () => reject(new Error('Could not read ' + (file.name || 'file')));
    reader.readAsDataURL(file);
  });
}

async function addFiles(fileList) {
  const files = Array.from(fileList || []);
  if (!files.length) return;
  let added = 0;
  for (const f of files) {
    if (S.attachments.length >= MAX_ATTACH_FILES) { toast(`Max ${MAX_ATTACH_FILES} files per message`, true); break; }
    if (f.size > MAX_ATTACH_BYTES) { toast(`${f.name} is too large (max 8 MB per file)`, true); continue; }
    try {
      S.attachments.push(await fileToAttachment(f));
      added++;
    } catch (e) { toast(e.message, true); }
  }
  renderAttachBar();
  if (added) toast(`Attached ${added} file(s) — ${S.attachments.length} ready to send`);
}

function renderAttachBar() {
  const bar = $('#attach-bar');
  if (!bar) return;
  const list = S.attachments || [];
  if (!list.length) { bar.hidden = true; bar.innerHTML = ''; if (!S.busy) setBusy(false); return; }
  bar.hidden = false;
  bar.innerHTML = list.map((a, i) =>
    `<span class="attach-chip"><span class="name">📎 ${esc(a.name)}</span><span class="muted small">${esc(fmtBytes(a.size))}</span><button type="button" data-att-remove="${i}" title="Remove attachment">✕</button></span>`).join('');
  if (!S.busy) setBusy(false);
}

function clearAttachments() {
  S.attachments = [];
  renderAttachBar();
}

/* --------------------- send-while-working: queue / interrupt --------------------- */
function openBusyModal(pending) {
  S.pendingSend = pending;
  const modal = $('#busy-modal');
  const prev = $('#busy-msg-preview');
  if (prev) {
    const att = (pending.attachments || []).length
      ? `\n📎 ${pending.attachments.map((a) => a.name).join(', ')}` : '';
    prev.textContent = (pending.text || '').slice(0, 600) + att;
  }
  if (modal) modal.hidden = false;
}

function closeBusyModal() {
  const modal = $('#busy-modal');
  if (modal) modal.hidden = true;
  S.pendingSend = null;
}

function queuedFor(key) {
  if (!S.queued[key]) S.queued[key] = [];
  return S.queued[key];
}

function renderQueuedBar() {
  const bar = $('#queued-bar');
  if (!bar) return;
  const key = currentConvKey();
  const list = S.queued[key] || [];
  if (!list.length) { bar.hidden = true; bar.innerHTML = ''; return; }
  bar.hidden = false;
  bar.innerHTML = list.map((q, i) => {
    const txt = (q.text || '').replace(/\s+/g, ' ').slice(0, 70);
    const att = (q.attachments || []).length ? ` 📎${q.attachments.length}` : '';
    return `<span class="queued-chip"><span class="q-label">Queued ${i + 1}</span>` +
      `<span class="name">${esc(txt)}${att}</span>` +
      `<button type="button" data-q-edit="${i}" title="Edit queued message">✎</button>` +
      `<button type="button" data-q-del="${i}" title="Delete queued message">✕</button></span>`;
  }).join('');
}

function migrateQueued(oldKey, newKey) {
  if (!oldKey || !newKey || oldKey === newKey) return;
  const list = S.queued[oldKey];
  if (!list || !list.length) return;
  S.queued[newKey] = (S.queued[newKey] || []).concat(list);
  delete S.queued[oldKey];
}

async function startTurn(text, attachments = [], opts = {}) {
  const key = currentConvKey();
  const ta = $('#chat-input');
  setBusy(true);
  setQuickReplies([]);
  hideSlashPopup();
  appendUser(text, attachments);
  if (ta && !opts.keepInput) { ta.value = ''; autoGrow(); }
  if (!opts.keepInput) clearAttachments();
  const refs = appendPending();
  const started = Date.now() / 1000;
  const job = {jobId: '', key, sessionId: S.sessionId || '', started, userText: text,
               events: [], activity: [], refs, finished: false, timer: null, attachments};
  S.running[key] = job;
  try {
    const res = await api('/api/chat', {method: 'POST', body: {session_id: S.sessionId, text, attachments}});
    job.jobId = res.job_id;
    if (res.session_id) job.sessionId = res.session_id;
    pollJob(job);
  } catch (e) {
    job.finished = true;
    finalizeJobError(job, e.message);
  }
}

async function maybeSendQueued(key) {
  if (!key || S.running[key]) return;
  const list = S.queued[key] || [];
  if (!list.length) return;
  if (currentConvKey() !== key) { renderQueuedBar(); return; }
  const item = list.shift();
  if (!list.length) delete S.queued[key];
  renderQueuedBar();
  // Keep whatever the user is drafting/attaching now; only the queued item is sent.
  await startTurn(item.text, item.attachments || [], {keepInput: true});
}

async function interruptAndSend(pending) {
  const key = pending.key || currentConvKey();
  const running = S.running[key];
  if (running && !running.finished) {
    for (let i = 0; i < 20 && !running.jobId && !running.finished; i++) {
      await new Promise((r) => setTimeout(r, 50));
    }
    if (running.jobId) {
      try {
        await api('/api/chat/cancel', {method: 'POST', body: {job_id: running.jobId, session_id: S.sessionId || ''}});
      } catch (e) { /* server may have just finished */ }
    }
    if (running.timer) clearTimeout(running.timer);
    running.finished = true;
    finalizeInterrupted(running, '⏹ Interrupted — sending your new message now.', {skipQueue: true});
  }
  const ta = $('#chat-input');
  const keep = !!(ta && ta.value.trim() && ta.value.trim() !== pending.text);
  await startTurn(pending.text, pending.attachments || [], {keepInput: keep});
}

async function sendMessage(textOverride) {
  const key = currentConvKey();
  const ta = $('#chat-input');
  let text = String(textOverride !== undefined ? textOverride : (ta ? ta.value : '')).trim();
  const attachments = (S.attachments || []).slice();
  if (!text && !attachments.length) return;
  if (!text && attachments.length) text = 'Analyze the attached file(s).';
  const running = S.running[key];
  if (running && !running.finished) {
    openBusyModal({text, attachments, key});
    return;
  }
  await startTurn(text, attachments);
}

/* ------------------------------ badges ------------------------------ */
function renderBadges() {
  const assessments = (S.state && S.state.assessments) || S.assessments || [];
  const totalFindings = assessments.reduce((a, x) => a + Number(x.findings || 0), 0);
  const nt = document.querySelector('#nav-task-count');
  const nf = document.querySelector('#nav-finding-count');
  if (nt) nt.textContent = assessments.length ? String(assessments.length) : '';
  if (nf) nf.textContent = totalFindings ? String(totalFindings) : '';
}

/* ------------------------------ findings page ------------------------------ */
function findingDetailHtml(f) {
  const d = f.detail || {};
  const evidence = d.evidence || f.proof || '';
  const metaRows = [];
  const addMeta = (label, val) => { if (val) metaRows.push(`<div><span class="muted small">${esc(label)}:</span> ${val}</div>`); };
  addMeta('Category', esc(f.category || '—'));
  addMeta('CWE', esc(f.cwe || '—'));
  addMeta('OWASP', esc(f.owasp || '—'));
  addMeta('Confidence', f.confidence != null ? Math.round(Number(f.confidence) * 100) + '%' : '—');
  addMeta('Validation', esc(f.validation_status || '—'));
  addMeta('Parameter', d.param ? `<code>${esc(d.param)}</code>` : '');
  addMeta('Payload', d.payload ? `<code>${esc(d.payload)}</code>` : '');
  addMeta('Request', d.url ? `<span class="asset-cell">${esc(d.url)}</span>` : '');
  addMeta('Assessment', f.assessment_id ? `<code>${esc(f.assessment_id)}</code>` : '');
  return `<div class="finding-detail-grid">
    <div class="finding-detail">
      ${f.explanation ? `<h4>What it is</h4><div>${esc(f.explanation)}</div>` : ''}
      ${f.impact ? `<h4>Why it matters</h4><div>${esc(f.impact)}</div>` : ''}
      ${evidence ? `<h4>Evidence (from the target)</h4><pre class="proof-box">${esc(evidence)}</pre>` : ''}
      ${f.poc ? `<h4>Proof of concept</h4><div>${esc(f.poc)}</div>` : ''}
      ${f.remediation ? `<h4>How to fix it</h4><div>${esc(f.remediation)}</div>` : ''}
    </div>
    <div class="finding-detail">
      <h4>Details</h4>
      <div class="stack" style="gap:4px">${metaRows.join('')}</div>
      ${f.assessment_id ? `<div class="msg-actions"><button class="btn btn-sm" data-open-report="${esc(f.assessment_id)}">Open full report ↗</button><button class="btn btn-sm" data-open-tasks="${esc(f.assessment_id)}">Task timeline</button>${f.id ? `<button class="btn btn-sm" data-open-evidence="${esc(f.id)}">Evidence replay</button>` : ''}</div>` : ''}
    </div>
  </div>`;
}

function renderFindingsStats() {
  const c = S.findingCounts || {};
  const total = S.findings.length;
  const cards = [
    ['total', 'Total findings', total],
    ['crit', 'Critical', c.critical || 0],
    ['high', 'High', c.high || 0],
    ['med', 'Medium', c.medium || 0],
    ['low', 'Low', c.low || 0],
    ['info', 'Info', c.info || 0],
  ];
  const el = $('#findings-stats');
  if (!el) return;
  el.innerHTML = cards.map(([cls, label, val]) => `
    <div class="stat-card ${cls}">
      <div class="label">${esc(label)}</div>
      <div class="value">${fmtNum(val)}</div>
      <div class="sub">${cls === 'total' ? 'across assessments' : 'severity'}</div>
    </div>`).join('');
}

function renderFindings() {
  const tbody = $('#findings-body');
  const empty = $('#findings-empty');
  if (!tbody) return;
  const f = S.findingFilter;
  const q = (f.q || '').trim().toLowerCase();
  const list = S.findings.filter((x) => {
    if (f.sev !== 'all' && String(x.severity || 'info').toLowerCase() !== f.sev) return false;
    if (f.aid && x.assessment_id !== f.aid) return false;
    if (q) {
      const hay = [x.title, x.asset, x.cwe, x.owasp, x.explanation, x.category, x.assessment_id, x.assessment_objective].join(' ').toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });
  tbody.innerHTML = list.map((x, i) => {
    const d = x.detail || {};
    const subParts = [];
    if (x.owasp) subParts.push(x.owasp);
    if (d.param) subParts.push('param ' + d.param);
    if (x.category) subParts.push(x.category);
    return `<tr class="data-row" data-idx="${i}">
      <td><button class="chev" aria-label="Expand">▸</button></td>
      <td>${sevBadge(x.severity)}</td>
      <td><div class="finding-title">${esc(x.title || '')}</div>
          <div class="finding-sub">${esc(subParts.join(' · '))}</div></td>
      <td><span class="asset-cell">${esc(x.asset || '')}</span></td>
      <td>${statusBadge(x.validation_status)}</td>
      <td><code>${esc(x.assessment_id || '')}</code><div class="finding-sub">${esc((x.assessment_objective || '').slice(0, 60))}</div></td>
      <td><button class="btn btn-sm" data-open-report="${esc(x.assessment_id || '')}">Report ↗</button>
          <button class="btn btn-sm" data-open-evidence="${esc(x.id || '')}">Evidence</button></td>
    </tr>
    <tr class="detail-row" hidden><td colspan="7">${findingDetailHtml(x)}</td></tr>`;
  }).join('');
  if (empty) empty.hidden = list.length > 0;
  const sv = $('#finding-sev');
  if (sv) $$('.seg-btn', sv).forEach((b) => b.classList.toggle('active', b.dataset.sev === f.sev));
  const fa = $('#finding-assessment');
  if (fa) {
    const ids = Array.from(new Set(S.findings.map((x) => x.assessment_id).filter(Boolean)));
    const cur = f.aid || '';
    if (fa.dataset.count !== String(ids.length) || fa.value !== cur) {
      fa.innerHTML = '<option value="">All assessments</option>' + ids.map((id) => `<option value="${esc(id)}">${esc(id)}</option>`).join('');
      fa.dataset.count = String(ids.length);
    }
    fa.value = ids.includes(cur) ? cur : '';
  }
}

async function loadFindings() {
  try {
    const data = await api('/api/findings');
    S.findings = data.findings || [];
    S.findingCounts = data.counts || {};
    renderFindingsStats();
    renderFindings();
  } catch (e) {
    toast('Could not load findings: ' + e.message, true);
  }
}

/* ------------------------------ tasks page ------------------------------ */
function renderAssessmentList() {
  const el = $('#assessment-list');
  if (!el) return;
  if (!S.assessments.length) {
    el.innerHTML = `<div class="empty-panel">No assessments yet.<br><br>Open <b>Chat</b> and give a target, e.g.<br><code>find vulnerabilities or bugs for https://your-lab-site</code><br><br>Only test systems you are authorized to test.</div>`;
    return;
  }
  el.innerHTML = S.assessments.map((a) => {
    const sev = a.severity || {};
    const mini = ['critical', 'high', 'medium', 'low', 'info'].filter((k) => sev[k]).map((k) => sevBadge(k) + `<span class="small muted">${sev[k]}</span>`).join(' ');
    const t = a.tasks || {};
    const done = (t.completed || 0) + (t.failed || 0) + (t.blocked || 0);
    return `<div class="task-card ${a.id === S.selectedAssessment ? 'active' : ''}" data-id="${esc(a.id)}">
      <div class="tc-top"><span class="tc-id">${esc(a.id)}</span>${statusBadge(a.status)}</div>
      <div class="tc-obj">${esc(a.objective || '(no objective)')}</div>
      <div class="tc-meta"><span>${esc(fmtAgo(a.created))}</span><span>·</span><span>${a.findings || 0} finding(s)</span>
        <span>·</span><span>${done}/${a.task_count || 0} tasks</span>${mini ? ' ' + mini : ''}</div>
    </div>`;
  }).join('');
}

function renderAssessmentDetail() {
  const el = $('#assessment-detail');
  if (!el) return;
  const d = S.assessmentDetail;
  if (!d) {
    el.innerHTML = '<div class="empty-panel">Select an assessment to see its agent timeline, metrics and report.</div>';
    return;
  }
  const a = d.assessment || {};
  const aid = a.id || '';
  const metricCards = [];
  const m = (d.metrics && d.metrics[0]) || null;
  if (m) {
    metricCards.push(['HTTP requests', m.http_requests ?? '—']);
    metricCards.push(['Pages crawled', m.pages_crawled ?? '—']);
    metricCards.push(['Injection points', m.injection_points ?? '—']);
    metricCards.push(['API endpoints (JS)', m.api_endpoints ?? '—']);
    metricCards.push(['Engine time', (m.elapsed_s ?? '—') + 's']);
    metricCards.push(['Crawl time', (m.crawl_s ?? '—') + 's']);
    const lp = m.llm_plan || {};
    const la = m.llm_analysis || {};
    if (lp.provider) metricCards.push(['Planner (LLM)', `${Math.round((lp.latency_ms || 0) / 100) / 10}s · ${fmtNum(lp.tokens || 0)} tok`]);
    if (la.provider) metricCards.push(['Analyst (LLM)', `${Math.round((la.latency_ms || 0) / 100) / 10}s · ${fmtNum(la.tokens || 0)} tok`]);
  }
  const tasks = (d.tasks || []).map((t) => {
    const st = String(t.status || '').toLowerCase();
    const icon = st === 'completed' ? '✓' : (st === 'failed' || st === 'blocked') ? '!' : st === 'running' ? '●' : '○';
    const dur = t.duration_s != null ? (t.duration_s + 's') : '';
    return `<div class="tl-row ${esc(st)}">
      <span class="tl-icon">${icon}</span>
      <div class="tl-body">
        <div class="tl-top"><span class="tl-agent">${esc(t.agent_type || 'agent')}</span>${statusBadge(t.status)}
          <span class="tl-right">${t.findings_count ? t.findings_count + ' finding(s)' : ''} ${esc(dur)}</span></div>
        <div class="tl-obj">${esc(t.objective || '')}${t.error ? ' — <span style="color:var(--danger)">' + esc(t.error) + '</span>' : ''}</div>
      </div>
    </div>`;
  }).join('');
  const findings = (d.findings || []).map((f) => `
    <div class="mini-finding">${sevBadge(f.severity)}
      <div style="min-width:0"><div class="finding-title">${esc(f.title || '')}</div>
      <div class="finding-sub">${esc(f.asset || '')} · ${esc(f.validation_status || '')}</div></div>
    </div>`).join('') || '<div class="muted small">No findings recorded.</div>';
  const steps = (d.next_steps || []).map((s) => `<li>${esc(s)}</li>`).join('');
  const swarmBlocks = (d.tasks || []).filter((t) => t.statistics && t.statistics.swarm).map((t) => {
    const sw = t.statistics.swarm;
    const ags = sw.agents || [];
    const doneN = ags.filter((a) => a.status === 'completed').length;
    const cards = ags.map((a) => `<div class="swarm-card ${esc(a.status || '')}">
      <div class="sw-name"><span class="dot ${a.status === 'completed' ? 'online' : (a.status === 'failed' ? 'offline' : '')}"></span>
        ${esc(a.name)}${statusBadge(a.status)}</div>
      <div class="sw-role">${esc(a.role || '')} · ${esc(a.phase || '')}</div>
      <div class="sw-job">${esc(a.job || '')}</div>
      <div class="sw-meta">${Number(a.elapsed_s || 0).toFixed(2)}s · ${a.findings || 0} finding(s)${a.error ? ' · ' + esc(a.error.slice(0, 60)) : ''}</div>
    </div>`).join('');
    return `<div style="margin-bottom:12px">
      <div class="muted small" style="margin-bottom:4px"><b>${esc(t.agent_type || 'web')} agent</b> — ${esc(t.objective || '')}<br>
      ${ags.length} specialist sub-agents · ${doneN} completed${sw.failed ? ' · ' + sw.failed + ' failed' : ''} ·
      max concurrent ${sw.max_concurrent || 0} · swarm width ${sw.width || 0} ·
      parallel work ${sw.phase_elapsed_sum_s || 0}s vs sequential sum ${sw.phase_serial_sum_s || 0}s</div>
      <div class="swarm-grid">${cards}</div></div>`;
  }).join('');
  const swarmHtml = swarmBlocks ? `<div class="summary-box"><h4>Sub-agent swarm — specialist agents working in parallel</h4>${swarmBlocks}</div>` : '';
  el.innerHTML = `
    <div class="detail-head">
      <div><h2>${esc(a.objective || 'Assessment')}</h2>
        <div class="detail-sub"><code>${esc(aid)}</code>${statusBadge(a.status)}<span>${esc(fmtTime(a.created))}</span>
          <span>${d.findings.length} finding(s)</span><span>${d.evidence_count} evidence record(s)</span></div></div>
      <div class="detail-actions">
        <button class="btn" data-open-report="${esc(aid)}">Open report ↗</button>
        <button class="btn" data-open-findings="${esc(aid)}">View findings</button>
      </div>
    </div>
    ${d.summary ? `<div class="summary-box"><h4>Executive summary</h4><div>${esc(d.summary)}</div>
      ${steps ? `<h4 style="margin-top:10px">Recommended next steps</h4><ol style="margin:0;padding-left:18px">${steps}</ol>` : ''}</div>`
      : '<div class="summary-box"><h4>Executive summary</h4><div class="muted">No summary recorded for this assessment.</div></div>'}
    ${metricCards.length ? `<div class="metrics-grid">${metricCards.map(([lab, val]) => `<div class="metric"><div class="m-val">${esc(val)}</div><div class="m-lab">${esc(lab)}</div></div>`).join('')}</div>` : ''}
    ${swarmHtml}
    <h3 style="margin:12px 0 4px;font-size:13px">Agent task timeline</h3>
    <div class="timeline">${tasks || '<div class="muted small">No tasks.</div>'}</div>
    <h3 style="margin:16px 0 4px;font-size:13px">Findings (${d.findings.length})</h3>
    <div class="mini-findings">${findings}</div>
    <details class="card" style="margin-top:16px;box-shadow:none">
      <summary style="cursor:pointer;font-weight:700;font-size:13px">Full evidence-backed report</summary>
      <div class="msg-card" style="margin-top:10px">${renderMarkdown(d.report_md || '')}</div>
    </details>`;
}

async function loadAssessmentDetail(aid) {
  try {
    S.assessmentDetail = await api('/api/assessments/' + encodeURIComponent(aid));
    renderAssessmentDetail();
  } catch (e) {
    toast('Could not load assessment: ' + e.message, true);
  }
}

async function loadAssessments() {
  try {
    const data = await api('/api/assessments');
    S.assessments = data.assessments || [];
    if (S.state) S.state.assessments = S.assessments;
    if (S.selectedAssessment && !S.assessments.some((a) => a.id === S.selectedAssessment)) S.selectedAssessment = '';
    if (!S.selectedAssessment && S.assessments.length) S.selectedAssessment = S.assessments[0].id;
    renderAssessmentList();
    renderBadges();
    if (S.selectedAssessment) await loadAssessmentDetail(S.selectedAssessment);
    else { S.assessmentDetail = null; renderAssessmentDetail(); }
  } catch (e) {
    toast('Could not load assessments: ' + e.message, true);
  }
}

/* ------------------------------ sessions page ------------------------------ */
function renderSessionsPage() {
  const body = $('#sessions-body');
  const empty = $('#sessions-empty');
  if (!body) return;
  const sessions = S.sessions || [];
  body.innerHTML = sessions.map((s) => `<tr>
    <td><b>${esc(s.title || 'New session')}</b></td>
    <td><code>${esc(s.id)}</code></td>
    <td>${s.messages || 0}</td>
    <td>${s.finding_count ? `<button class="link-btn" data-sess-action="findings" data-id="${esc(s.id)}">${s.finding_count} finding(s)</button>` : '0'}</td>
    <td>${esc(fmtTime(s.updated))}<div class="finding-sub">${esc(fmtAgo(s.updated))}</div></td>
    <td><button class="btn btn-sm" data-sess-action="open" data-id="${esc(s.id)}">Open</button>
        <button class="btn btn-sm" data-sess-action="rename" data-id="${esc(s.id)}">Rename</button>
        <button class="btn btn-sm btn-danger" data-sess-action="delete" data-id="${esc(s.id)}">Delete</button></td>
  </tr>`).join('');
  if (empty) empty.hidden = sessions.length > 0;
}

async function loadSessionsPage() {
  await refreshSessions();
  renderSessionsPage();
}

/* ------------------------------ models page ------------------------------ */
function fmtPrice(p) {
  const pr = p.prices || {};
  const parts = [];
  if (Number(pr.input)) parts.push('in €' + pr.input);
  if (Number(pr.output)) parts.push('out €' + pr.output);
  return parts.join(' · ');
}

function profileHealth(p, data) {
  const prov = ((data.providers) || []).find((x) => x.name === p.name);
  if (p.breaker && p.breaker.open) {
    return {cls: 'offline', label: 'cooldown ' + Math.ceil(p.breaker.cooldown_remaining_s || 0) + 's',
            err: p.breaker.last_error || ''};
  }
  if (!p.key_set && p.format !== 'ollama') return {cls: 'offline', label: 'no key', err: ''};
  if (prov && prov.reachable) return {cls: 'online', label: 'online', err: ''};
  if (prov && prov.error) return {cls: 'offline', label: 'offline', err: prov.error};
  return {cls: 'online', label: 'configured', err: ''};
}

function renderProfiles(data) {
  const profiles = data.profiles || [];
  const grid = $('#profiles-grid');
  const empty = $('#profiles-empty');
  const strip = $('#llm-pool-strip');
  if (empty) empty.hidden = profiles.length > 0;
  if (strip) {
    const pool = data.pool || {};
    const members = pool.members || [];
    strip.hidden = members.length === 0;
    if (members.length) {
      const cool = (pool.backoff_seconds || []).map((s) => s >= 60 ? Math.round(s / 60) + 'm' : s + 's').join(' → ');
      strip.innerHTML = `<div class="pool-label">Failover pool order</div>
        <div class="pool-chain">${members.map((m) => `
          <span class="pool-chip ${m.active ? 'active' : ''} ${m.breaker && m.breaker.open ? 'open' : ''} ${m.pool_exclude ? 'excluded' : ''}"
                title="${esc(m.format)} · priority ${m.priority}${m.pool_exclude ? ' · excluded from pool' : ''}${m.breaker && m.breaker.open ? ' · ' + esc(m.breaker.last_error || 'cooling down') : ''}">
            <b>${m.order}.</b> ${esc(m.name)}${m.active ? ' <em>active</em>' : ''}${m.breaker && m.breaker.open ? ' <em>⏸ ' + Math.ceil(m.breaker.cooldown_remaining_s || 0) + 's</em>' : ''}
          </span>`).join('<span class="pool-arrow">→</span>')}</div>
        <div class="pool-actions">
          <span class="muted small">Active profile first, then priority (high → low). Hard failures (401/402/403/404) cool down immediately; transient failures after ${pool.soft_trip_after || 3} in a row. Cooldowns: ${esc(cool)}.</span>
          <button class="btn btn-sm" id="btn-pool-reset">↺ Reset all breakers</button>
        </div>`;
    }
  }
  if (!grid) return;
  grid.innerHTML = profiles.map((p) => {
    const h = profileHealth(p, data);
    const prov = ((data.providers) || []).find((x) => x.name === p.name);
    const usingThis = !!(p.active && prov && prov.preferred);
    const res = S.profileResults[p.id];
    const testing = S.profileTesting === p.id;
    const ctxK = p.context_window_k || (prov && prov.context_window ? Math.round(prov.context_window / 1000) : 0);
    return `<div class="profile-card ${p.active ? 'active' : ''} ${p.breaker && p.breaker.open ? 'breaker-open' : ''}">
      <div class="provider-head">
        <span class="dot ${h.cls}"></span>
        <span class="provider-name">${esc(p.name)}</span>
        ${p.active ? '<span class="badge validated">active</span>' : ''}
        <span class="badge neutral fmt">${esc(p.format)}</span>
      </div>
      <div class="provider-model">${esc(p.model)}</div>
      <div class="provider-meta">
        <span class="meta-chip">${ctxK ? esc(fmtCtx(ctxK * 1000)) : 'ctx auto'}</span>
        <span class="meta-chip">effort: ${esc(p.reasoning_effort || 'default')}</span>
        ${p.thinking_type ? `<span class="meta-chip">thinking: ${esc(p.thinking_type)}</span>` : ''}
        <span class="meta-chip">${p.streaming === false ? 'non-streaming' : 'streaming'}</span>
        <span class="meta-chip">${p.key_set ? 'key ' + esc(p.api_key_hint || 'set') : (p.format === 'ollama' ? 'keyless' : 'no key')}</span>
        ${p.priority ? `<span class="meta-chip">priority ${p.priority}</span>` : ''}
        ${p.max_tokens ? `<span class="meta-chip">max out ${p.max_tokens}</span>` : ''}
        ${p.pool_exclude ? '<span class="meta-chip">excluded from pool</span>' : ''}
        ${fmtPrice(p) ? `<span class="meta-chip">${esc(fmtPrice(p))}</span>` : ''}
        ${prov && prov.latency_ms ? `<span class="meta-chip">${Math.round(prov.latency_ms)} ms</span>` : ''}
        <span class="meta-chip" style="color:${h.cls === 'online' ? 'var(--ok)' : 'var(--danger)'}">${esc(h.label)}</span>
      </div>
      <div class="profile-url">${esc(p.base_url || '(format default endpoint)')}</div>
      ${h.err ? `<div class="provider-err">${esc(h.err)}</div>` : ''}
      ${res ? `<div class="pf-card-result ${res.ok ? 'ok' : 'err'}">${res.ok
        ? `✓ ${esc(String(res.latency_ms ?? 0))} ms · ${esc(res.model || p.model)} · reply: “${esc(String(res.reply || '').slice(0, 120))}”`
        : `✗ ${esc(res.error || 'failed')}`}</div>` : ''}
      <div class="provider-actions">
        ${usingThis ? '' : `<button class="btn btn-sm" data-profile-activate="${esc(p.id)}" title="Switch to this model and pin it as preferred">★ Use this model</button>`}
        <button class="btn btn-sm" data-profile-test="${esc(p.id)}" ${testing ? 'disabled' : ''}>${testing ? 'Testing…' : '⚡ Test'}</button>
        <button class="btn btn-sm" data-profile-edit="${esc(p.id)}">Edit</button>
        ${p.breaker && p.breaker.open ? `<button class="btn btn-sm" data-pool-reset="${esc(p.id)}">↺ Recover now</button>` : ''}
        <button class="btn btn-sm btn-danger" data-profile-delete="${esc(p.id)}">Delete</button>
      </div>
    </div>`;
  }).join('');
}

function renderModelsPage() {
  const data = S.models || (S.state && S.state.models);
  if (!data) return;
  S.profiles = data.profiles || [];
  renderProfiles(data);
  const grid = $('#providers-grid');
  if (grid) {
    const provs = (data.providers || []).filter((p) => p.kind !== 'profile');
    grid.innerHTML = provs.map((p) => `
      <div class="provider-card ${p.preferred ? 'preferred' : ''}">
        <div class="provider-head">
          <span class="dot ${p.reachable ? 'online' : 'offline'}"></span>
          <span class="provider-name">${esc(p.name)}</span>
          <span class="badge ${p.preferred ? 'validated' : 'neutral'}">${p.preferred ? 'preferred' : esc(p.kind)}</span>
        </div>
        <div class="provider-model">${esc(p.model || 'no model detected')}</div>
        <div class="provider-meta">
          <span class="meta-chip">${esc(fmtCtx(p.context_window))}</span>
          ${p.vision ? '<span class="meta-chip">vision</span>' : ''}
          ${p.latency_ms ? `<span class="meta-chip">${Math.round(p.latency_ms)} ms</span>` : ''}
          ${(p.efforts || []).length ? `<span class="meta-chip">effort: ${esc(p.efforts.join('/'))}</span>` : ''}
          ${p.effort ? `<span class="meta-chip">configured effort: ${esc(p.effort)}</span>` : ''}
          ${p.key_set ? `<span class="meta-chip">key ${esc(p.api_key_hint || 'set')}</span>` : ''}
          ${p.reachable ? '<span class="meta-chip" style="color:var(--ok)">online</span>' : '<span class="meta-chip" style="color:var(--danger)">offline</span>'}
        </div>
        ${p.base_url ? `<div class="profile-url">${esc(p.base_url)}</div>` : ''}
        ${p.error ? `<div class="provider-err">${esc(p.error)}</div>` : ''}
        <div class="provider-actions">
          ${p.preferred ? '' : `<button class="btn btn-sm" data-model-prefer="${esc(p.name)}">★ Use this model</button>`}
          ${p.editable ? `<button class="btn btn-sm" data-provider-edit="${esc(p.name)}">Edit</button>` : ''}
          ${p.kind === 'registry' ? `<button class="btn btn-sm btn-danger" data-model-remove="${esc(p.name)}">Remove</button>` : ''}
          ${p.kind === 'env' ? `<button class="btn btn-sm btn-danger" data-provider-delete="${esc(p.name)}">Delete</button>` : ''}
        </div>
      </div>`).join('') || '<div class="empty-panel">No model providers configured. The offline mock is always available.</div>';
  }
  const hb = $('#hidden-providers');
  if (hb) {
    const hidden = data.hidden_env_providers || [];
    hb.hidden = hidden.length === 0;
    hb.innerHTML = hidden.length ? `<span class="muted small">Deleted environment provider(s): ${hidden.map((n) => `<code>${esc(n)}</code>`).join(', ')}</span>
      <button class="btn btn-sm" id="btn-restore-env">↺ Restore hidden environment providers</button>` : '';
  }
  const me = $('#models-effort');
  if (me) me.value = data.effort || data.default_effort || 'xhigh';
  const mp = $('#models-permission');
  if (mp) mp.value = (S.state && S.state.permission) || data.permission || 'auto';
  const note = $('#effort-note');
  if (note) {
    const primary = (data.providers || []).find((p) => p.reachable && p.name !== 'mock');
    const tiers = primary && primary.efforts && primary.efforts.length ? primary.efforts.join(', ') : 'low, medium, high, xhigh, max, off';
    note.textContent = `Current effort: ${data.effort_override || data.effort || data.default_effort} (auto default = strongest tier the model advertises: ${data.default_effort || 'xhigh'}). Accepted tiers reported by the active model: ${tiers}. Ctrl+Shift+E or Ctrl+Shift+Up/Down cycles effort for the main agent and all sub-agents.`;
  }
  const sp = data.search || {};
  const sel = $('#search-provider-select');
  if (sel) {
    const cur = String(sp.selection ?? '').toLowerCase();
    const opts = ['random', 'false', ...(sp.status || []).map((x) => x.id)];
    sel.innerHTML = opts.map((id) => `<option value="${esc(id)}">${esc(id === 'random' ? 'random (auto, sticky + failover)' : id === 'false' ? 'false (disabled)' : id)}</option>`).join('');
    sel.value = opts.includes(cur) ? cur : 'random';
  }
  const spc = $('#search-provider-current');
  if (spc) spc.textContent = 'Current selection: ' + (sp.selection === 'false' ? 'disabled' : (sp.selection || 'random (auto)'));
  const list = $('#search-providers');
  if (list) {
    list.innerHTML = (sp.status || []).map((p) => `<div class="sp-row">
      <span class="dot ${p.connected ? 'online' : 'offline'}"></span>
      <span class="sp-id">${esc(p.id)}</span>
      <span>${esc(p.name || p.id)}</span>
      <span class="badge ${p.connected ? 'validated' : 'neutral'}">${p.connected ? 'connected' : 'not connected'}</span>
      <span class="muted small">${p.connected ? '' : 'env: ' + esc(p.env || '-')}</span>
      ${p.cooldown_s ? `<span class="badge potential">cooldown ${p.cooldown_s}s</span>` : ''}
    </div>`).join('') || '<div class="muted small">No search providers reported.</div>';
  }
}

async function loadModels(force = false) {
  try {
    const data = await api('/api/models' + (force ? '?force=1' : ''));
    S.models = data;
    if (S.state) S.state.models = data;
    renderModelsPage();
    renderSelectors();
    renderSidebar();
  } catch (e) {
    toast('Could not probe models: ' + e.message, true);
  }
}

/* ------------------------------ LLM profiles ------------------------------ */
const PROFILE_DEFAULTS = {
  openai: 'https://api.openai.com/v1',
  'openai-responses': 'https://api.openai.com/v1',
  anthropic: 'https://api.anthropic.com',
  ollama: 'http://127.0.0.1:11434/v1',
};

function profilePresets() {
  return (S.models && S.models.catalog) || [];
}

function fillPresetSelect() {
  const sel = $('#pf-preset');
  if (!sel) return;
  const cur = sel.value;
  const presets = profilePresets();
  sel.innerHTML = '<option value="">— choose a preset (optional) —</option>' + presets.map((m, i) =>
    `<option value="${i}">${esc(m.provider)} — ${esc(m.name)} (${esc(m.id)}) · ${esc(m.format)}</option>`).join('');
  if (cur !== '' && Number(cur) < presets.length) sel.value = cur;
}

function updateProfileHints() {
  const fmt = $('#pf-format') ? $('#pf-format').value : 'openai';
  const base = $('#pf-base-url');
  if (base) base.placeholder = PROFILE_DEFAULTS[fmt] || 'https://api.openai.com/v1';
  const hint = $('#pf-base-hint');
  if (hint) {
    const idx = $('#pf-preset') ? $('#pf-preset').value : '';
    const preset = idx !== '' ? profilePresets()[Number(idx)] : null;
    if (preset && preset.suggested_base_url && base && !base.value.trim()) {
      hint.innerHTML = `Suggested for ${esc(preset.name)}: <button type="button" class="link-btn" id="pf-use-suggested">${esc(preset.suggested_base_url)}</button> — or leave empty for the format default (${esc(PROFILE_DEFAULTS[fmt] || '')}).`;
      const btn = $('#pf-use-suggested');
      if (btn) btn.addEventListener('click', () => { base.value = btn.textContent; updateProfileHints(); });
    } else {
      hint.textContent = `Leave empty for the format default: ${PROFILE_DEFAULTS[fmt] || ''}.`;
    }
  }
  const mtf = $('#pf-max-tokens-field');
  if (mtf) { mtf.disabled = fmt !== 'openai'; if (fmt !== 'openai') mtf.value = ''; }
  const eb = $('#pf-extra-body');
  if (eb) eb.disabled = fmt !== 'openai-responses';
  const keyHint = $('#pf-key-hint');
  if (keyHint) {
    const id = $('#pf-id') ? $('#pf-id').value : '';
    const p = ((S.models && S.models.profiles) || []).find((x) => x.id === id);
    keyHint.textContent = p && p.key_set
      ? `Saved key: ${p.api_key_hint} — leave blank to keep it on the same endpoint/proxy.`
      : (fmt === 'ollama' ? 'Optional for Ollama (keyless local server).' : 'Stored locally only; never returned by the API.');
  }
}

function openProfileModal(profile) {
  const modal = $('#profile-modal');
  if (!modal) return;
  fillPresetSelect();
  const pr = (profile && profile.prices) || {};
  $('#pf-id').value = profile ? profile.id : '';
  $('#profile-modal-title').textContent = profile ? 'Edit LLM profile' : 'Add LLM profile';
  $('#profile-modal-sub').textContent = profile
    ? `Editing “${profile.name}”. Secrets are write-only.`
    : 'Configure a cloud API provider or local model server. Secrets are write-only.';
  $('#pf-name').value = profile ? profile.name : '';
  $('#pf-format').value = profile ? profile.format : 'openai';
  $('#pf-model').value = profile ? profile.model : '';
  $('#pf-base-url').value = profile ? (profile.base_url || '') : '';
  $('#pf-api-key').value = '';
  $('#pf-api-key').placeholder = profile && profile.key_set
    ? `saved ${profile.api_key_hint} — type to replace`
    : 'sk-… (stored locally, never shown again)';
  $('#pf-proxy').value = profile ? (profile.proxy || '') : '';
  $('#pf-effort').value = profile ? (profile.reasoning_effort || '') : '';
  $('#pf-thinking').value = profile ? (profile.thinking_type || '') : '';
  $('#pf-context-k').value = profile ? (profile.context_window_k || 0) : 0;
  $('#pf-max-tokens').value = profile ? (profile.max_tokens || 0) : 0;
  $('#pf-max-tokens-field').value = profile ? (profile.max_tokens_field || '') : '';
  $('#pf-timeout').value = profile ? (profile.request_timeout_seconds ?? 0) : 0;
  $('#pf-priority').value = profile ? (profile.priority || 0) : 0;
  $('#pf-streaming').checked = profile ? profile.streaming !== false : true;
  $('#pf-pool-exclude').checked = profile ? !!profile.pool_exclude : false;
  $('#pf-price-input').value = pr.input || 0;
  $('#pf-price-output').value = pr.output || 0;
  $('#pf-price-cache-read').value = pr.cache_read || 0;
  $('#pf-price-cache-write').value = pr.cache_write || 0;
  $('#pf-extra-body').value = profile ? (profile.extra_body || '') : '';
  $('#pf-custom-headers').value = profile ? (profile.custom_headers || '') : '';
  $('#pf-user-agent').value = profile ? (profile.user_agent || '') : '';
  $('#pf-preset').value = '';
  const picker = $('#pf-model-picker');
  picker.hidden = true;
  picker.innerHTML = '<option value="">— pick a fetched model —</option>';
  $('#pf-model-list').innerHTML = '';
  $('#pf-models-hint').textContent = 'Fetch models from the endpoint to pick a model id, or type it manually.';
  const res = $('#pf-test-result');
  res.hidden = true; res.textContent = ''; res.className = 'pf-result';
  updateProfileHints();
  modal.hidden = false;
  setTimeout(() => { const el = $('#pf-name'); if (el) el.focus(); }, 30);
}

function closeProfileModal() {
  const m = $('#profile-modal');
  if (m) m.hidden = true;
}

function profileFormPayload() {
  const id = $('#pf-id').value;
  const fmt = $('#pf-format').value;
  const num = (sel, def = 0) => {
    const v = $(sel).value.trim();
    const n = Number(v);
    return v === '' || Number.isNaN(n) ? def : n;
  };
  const payload = {
    name: $('#pf-name').value.trim(),
    format: fmt,
    model: $('#pf-model').value.trim(),
    base_url: $('#pf-base-url').value.trim(),
    api_key: $('#pf-api-key').value,
    proxy: $('#pf-proxy').value.trim(),
    reasoning_effort: $('#pf-effort').value,
    thinking_type: $('#pf-thinking').value,
    context_window_k: num('#pf-context-k', 0),
    max_tokens: num('#pf-max-tokens', 0),
    max_tokens_field: fmt === 'openai' ? $('#pf-max-tokens-field').value : '',
    request_timeout_seconds: num('#pf-timeout', 0),
    priority: num('#pf-priority', 0),
    streaming: $('#pf-streaming').checked,
    pool_exclude: $('#pf-pool-exclude').checked,
    extra_body: fmt === 'openai-responses' ? $('#pf-extra-body').value.trim() : '',
    custom_headers: $('#pf-custom-headers').value.trim(),
    user_agent: $('#pf-user-agent').value.trim(),
    prices: {
      input: num('#pf-price-input', 0), output: num('#pf-price-output', 0),
      cache_read: num('#pf-price-cache-read', 0), cache_write: num('#pf-price-cache-write', 0),
    },
  };
  if (id) payload.id = id;
  return payload;
}

function applyProfilesResponse(res) {
  if (!S.models) S.models = {};
  if (res.profiles) S.models.profiles = res.profiles;
  if (res.active_profile !== undefined) S.models.active_profile = res.active_profile;
  if (res.pool) S.models.pool = res.pool;
  renderModelsPage();
}

async function refreshProfiles() {
  const data = await api('/api/llm/profiles');
  if (!S.models) S.models = {};
  S.models.profiles = data.profiles || [];
  S.models.pool = data.pool || {members: []};
  S.models.active_profile = data.active || '';
  renderModelsPage();
  return data;
}

async function saveProfileForm(activate) {
  const payload = profileFormPayload();
  if (!payload.name) { toast('Profile name is required', true); return; }
  if (!payload.model) { toast('Model is required', true); return; }
  if (activate) payload.activate = true;
  const btn = activate ? $('#pf-save-activate') : $('#pf-save');
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = 'Saving…';
  try {
    const res = await api('/api/llm/profiles', {method: 'POST', body: payload});
    closeProfileModal();
    toast((activate ? 'Saved & activated ' : 'Saved profile ') + res.profile.name + handoffSuffix(res));
    applyProfilesResponse(res);
    loadModels(false);
  } catch (e) {
    toast(e.message, true);
  } finally {
    btn.disabled = false; btn.textContent = old;
  }
}

async function testProfileFromForm() {
  const payload = profileFormPayload();
  if (!payload.model) { toast('Model is required to test', true); return; }
  if (payload.id) payload.profile_id = payload.id;
  const btn = $('#pf-test');
  const resEl = $('#pf-test-result');
  btn.disabled = true; btn.textContent = 'Testing…';
  resEl.hidden = false; resEl.className = 'pf-result';
  resEl.textContent = 'Sending a minimal completion request…';
  try {
    const r = await api('/api/llm/test', {method: 'POST', body: payload});
    if (r.ok) {
      resEl.className = 'pf-result ok';
      resEl.textContent = `✓ Connected in ${r.latency_ms} ms · model ${r.model} · reply: “${r.reply}”`;
    } else {
      resEl.className = 'pf-result err';
      resEl.textContent = `✗ ${r.error || 'connection failed'}`;
    }
  } catch (e) {
    resEl.className = 'pf-result err';
    resEl.textContent = '✗ ' + e.message;
  } finally {
    btn.disabled = false; btn.textContent = '⚡ Test connection';
  }
}

async function fetchModelsFromForm() {
  const payload = profileFormPayload();
  if (payload.id) payload.profile_id = payload.id;
  const btn = $('#pf-fetch-models');
  const hint = $('#pf-models-hint');
  btn.disabled = true; btn.textContent = 'Fetching…';
  try {
    const r = await api('/api/llm/models', {method: 'POST', body: payload});
    if (!r.ok) {
      hint.textContent = '✗ ' + (r.error || 'could not list models');
      toast('Fetch models failed: ' + (r.error || 'unknown error'), true);
      return;
    }
    const models = r.models || [];
    $('#pf-model-list').innerHTML = models.map((m) => `<option value="${esc(m)}"></option>`).join('');
    const picker = $('#pf-model-picker');
    picker.innerHTML = '<option value="">— pick a fetched model —</option>' + models.map((m) => {
      const lim = (r.limits || {})[m] || {};
      const extra = lim.context_window ? ` · ${fmtCtx(lim.context_window)}` : '';
      return `<option value="${esc(m)}">${esc(m)}${esc(extra)}</option>`;
    }).join('');
    picker.hidden = models.length === 0;
    const cur = $('#pf-model').value.trim();
    if (cur && models.includes(cur)) picker.value = cur;
    hint.textContent = `${models.length} model(s) fetched — pick from the list or keep typing.`;
    toast(`Fetched ${models.length} model(s)`);
  } catch (e) {
    hint.textContent = '✗ ' + e.message;
    toast(e.message, true);
  } finally {
    btn.disabled = false; btn.textContent = '⇣ Fetch models';
  }
}

async function testSavedProfile(id) {
  S.profileTesting = id;
  renderModelsPage();
  try {
    const r = await api('/api/llm/test', {method: 'POST', body: {profile_id: id}});
    S.profileResults[id] = r;
  } catch (e) {
    S.profileResults[id] = {ok: false, error: e.message};
  } finally {
    S.profileTesting = '';
    renderModelsPage();
  }
}

async function activateProfile(id) {
  try {
    const res = await api('/api/llm/profiles/active', {method: 'POST', body: {id}});
    applyProfilesResponse(res);
    toast('Using model: ' + ((res.profile && res.profile.name) || id) + handoffSuffix(res));
    loadModels(false);
  } catch (e) { toast(e.message, true); }
}

async function deleteProfile(id) {
  const p = ((S.models && S.models.profiles) || []).find((x) => x.id === id);
  if (!window.confirm(`Delete LLM profile “${p ? p.name : id}”?`)) return;
  try {
    const res = await api('/api/llm/profiles/' + encodeURIComponent(id), {method: 'DELETE'});
    delete S.profileResults[id];
    applyProfilesResponse(res);
    toast('Deleted profile ' + (p ? p.name : id) + handoffSuffix(res));
    loadModels(false);
  } catch (e) { toast(e.message, true); }
}

async function resetPool(id) {
  try {
    await api('/api/llm/pool/reset', {method: 'POST', body: id ? {id} : {}});
    await refreshProfiles();
    toast(id ? 'Breaker cleared — profile will be retried' : 'All breakers cleared');
  } catch (e) { toast(e.message, true); }
}

function bindProfileUI() {
  const add = $('#btn-add-profile');
  if (add) add.addEventListener('click', () => openProfileModal(null));
  const closeBtn = $('#profile-modal-close');
  if (closeBtn) closeBtn.addEventListener('click', closeProfileModal);
  const cancel = $('#pf-cancel');
  if (cancel) cancel.addEventListener('click', closeProfileModal);
  const modal = $('#profile-modal');
  if (modal) modal.addEventListener('click', (ev) => { if (ev.target === modal) closeProfileModal(); });
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && modal && !modal.hidden) closeProfileModal();
  });
  const form = $('#profile-form');
  if (form) form.addEventListener('submit', (ev) => { ev.preventDefault(); saveProfileForm(false); });
  const saveAct = $('#pf-save-activate');
  if (saveAct) saveAct.addEventListener('click', () => saveProfileForm(true));
  const testBtn = $('#pf-test');
  if (testBtn) testBtn.addEventListener('click', testProfileFromForm);
  const fetchBtn = $('#pf-fetch-models');
  if (fetchBtn) fetchBtn.addEventListener('click', fetchModelsFromForm);
  const fmt = $('#pf-format');
  if (fmt) fmt.addEventListener('change', updateProfileHints);
  const baseUrl = $('#pf-base-url');
  if (baseUrl) baseUrl.addEventListener('input', updateProfileHints);
  const preset = $('#pf-preset');
  if (preset) preset.addEventListener('change', () => {
    const idx = preset.value;
    const p = idx !== '' ? profilePresets()[Number(idx)] : null;
    if (p) {
      $('#pf-format').value = p.format;
      $('#pf-model').value = p.id;
      if (p.context_k && (!Number($('#pf-context-k').value) || !$('#pf-context-k').value)) {
        $('#pf-context-k').value = p.context_k;
      }
      if (p.suggested_base_url && !$('#pf-base-url').value.trim()) {
        $('#pf-base-url').value = p.suggested_base_url;
      }
    }
    updateProfileHints();
  });
  const picker = $('#pf-model-picker');
  if (picker) picker.addEventListener('change', () => {
    if (picker.value) { $('#pf-model').value = picker.value; updateProfileHints(); }
  });
  const pgrid = $('#profiles-grid');
  if (pgrid) pgrid.addEventListener('click', async (ev) => {
    const act = ev.target.closest('[data-profile-activate]');
    if (act) { await activateProfile(act.dataset.profileActivate); return; }
    const test = ev.target.closest('[data-profile-test]');
    if (test) { await testSavedProfile(test.dataset.profileTest); return; }
    const edit = ev.target.closest('[data-profile-edit]');
    if (edit) {
      const p = ((S.models && S.models.profiles) || []).find((x) => x.id === edit.dataset.profileEdit);
      if (p) openProfileModal(p);
      return;
    }
    const del = ev.target.closest('[data-profile-delete]');
    if (del) { await deleteProfile(del.dataset.profileDelete); return; }
    const rec = ev.target.closest('[data-pool-reset]');
    if (rec) { await resetPool(rec.dataset.poolReset); }
  });
  const strip = $('#llm-pool-strip');
  if (strip) strip.addEventListener('click', (ev) => {
    if (ev.target.closest('#btn-pool-reset')) resetPool('');
  });
}

/* ------------------------------ connected / env providers ------------------------------ */
function applyModelsData(data) {
  if (!data) return;
  S.models = data;
  if (S.state) S.state.models = data;
  renderModelsPage();
  renderSelectors();
  renderSidebar();
}

function providerByName(name) {
  return ((S.models && S.models.providers) || []).find((p) => p.name === name);
}

function openProviderModal(p) {
  const modal = $('#provider-modal');
  if (!modal || !p) return;
  $('#prov-kind').value = p.kind || '';
  $('#prov-id').value = p.provider_id || p.name || '';
  $('#provider-modal-title').textContent = p.kind === 'env' ? 'Edit environment provider' : 'Edit connected server';
  $('#provider-modal-sub').textContent = `${p.name} · ${p.kind === 'env'
    ? 'environment provider (overrides stored in data/env_providers.json)'
    : 'quick-connected server'}`;
  $('#prov-name').value = p.name || '';
  $('#prov-base-url').value = p.base_url || '';
  $('#prov-model').value = p.model || '';
  $('#prov-key').value = '';
  $('#prov-key').placeholder = p.key_set
    ? `saved ${p.api_key_hint || ''} — type to replace`
    : 'no key saved (optional for local servers)';
  $('#prov-key-hint').textContent = p.key_set
    ? 'Leave blank to keep the saved key. Changing the base URL of a cloud provider requires entering the key again.'
    : (p.kind === 'env'
        ? 'Environment providers read the key from .env unless you enter one here.'
        : 'Optional for local OpenAI-compatible servers.');
  $('#prov-effort').value = p.effort || '';
  $('#prov-note').textContent = p.kind === 'env'
    ? 'Changes are stored locally in data/env_providers.json (mode 0600) and applied on top of .env. Delete hides the provider until you restore it.'
    : 'Changes are stored in data/model_servers.json (mode 0600).';
  modal.hidden = false;
  setTimeout(() => { const el = $('#prov-name'); if (el) el.focus(); }, 30);
}

function closeProviderModal() {
  const m = $('#provider-modal');
  if (m) m.hidden = true;
}

async function saveProviderForm() {
  const payload = {
    kind: $('#prov-kind').value,
    provider_id: $('#prov-id').value,
    name: $('#prov-name').value.trim(),
    base_url: $('#prov-base-url').value.trim(),
    model: $('#prov-model').value.trim(),
    api_key: $('#prov-key').value,
    effort: $('#prov-effort').value,
  };
  if (!payload.name) { toast('Name is required', true); return; }
  const btn = $('#prov-save');
  const old = btn.textContent;
  btn.disabled = true; btn.textContent = 'Saving…';
  try {
    const res = await api('/api/providers/update', {method: 'POST', body: payload});
    closeProviderModal();
    toast('Saved provider ' + ((res.provider && res.provider.name) || payload.name));
    applyModelsData(res.models);
  } catch (e) {
    toast(e.message, true);
  } finally {
    btn.disabled = false; btn.textContent = old;
  }
}

async function deleteProviderByName(name) {
  const p = providerByName(name);
  if (!p) return;
  const msg = `Delete provider “${p.name}”?` + (p.kind === 'env'
    ? '\n\nThe environment provider is hidden until you click “Restore hidden environment providers”.'
    : '');
  if (!window.confirm(msg)) return;
  try {
    const res = await api('/api/providers/delete', {method: 'POST',
      body: {kind: p.kind, provider_id: p.provider_id || p.name, name: p.name}});
    toast('Deleted provider ' + (res.deleted || p.name));
    applyModelsData(res.models);
  } catch (e) { toast(e.message, true); }
}

async function restoreEnvProviders() {
  try {
    const res = await api('/api/providers/restore', {method: 'POST', body: {}});
    const n = (res.restored || []).length;
    toast(n ? `Restored ${n} environment provider(s)` : 'Nothing to restore');
    applyModelsData(res.models);
  } catch (e) { toast(e.message, true); }
}

function bindProviderUI() {
  const modal = $('#provider-modal');
  if (!modal) return;
  const closeBtn = $('#provider-modal-close');
  if (closeBtn) closeBtn.addEventListener('click', closeProviderModal);
  const cancel = $('#prov-cancel');
  if (cancel) cancel.addEventListener('click', closeProviderModal);
  modal.addEventListener('click', (ev) => { if (ev.target === modal) closeProviderModal(); });
  document.addEventListener('keydown', (ev) => {
    if (ev.key === 'Escape' && !modal.hidden) closeProviderModal();
  });
  const form = $('#provider-form');
  if (form) form.addEventListener('submit', (ev) => { ev.preventDefault(); saveProviderForm(); });
  const grid = $('#providers-grid');
  if (grid) grid.addEventListener('click', async (ev) => {
    const edit = ev.target.closest('[data-provider-edit]');
    if (edit) {
      const p = providerByName(edit.dataset.providerEdit);
      if (p) openProviderModal(p);
      return;
    }
    const del = ev.target.closest('[data-provider-delete]');
    if (del) { await deleteProviderByName(del.dataset.providerDelete); }
  });
  const hb = $('#hidden-providers');
  if (hb) hb.addEventListener('click', (ev) => {
    if (ev.target.closest('#btn-restore-env')) restoreEnvProviders();
  });
}

/* ------------------------------ tools & workspace ------------------------------ */
function renderTools() {
  const tools = S.tools || [];
  const installed = tools.filter((t) => t.installed);
  const meta = $('#tools-meta');
  if (meta) meta.textContent = `${installed.length} installed · ${tools.length - installed.length} missing — discovery runs in parallel (asyncio.to_thread)`;
  const grid = $('#tools-grid');
  if (grid) {
    grid.innerHTML = tools.map((t) => `<div class="tool-card">
      <div class="t-name"><span class="dot ${t.installed ? 'online' : 'offline'}"></span>${esc(t.name)}
        <span class="badge ${t.installed ? 'validated' : 'neutral'}" style="margin-left:auto">${t.installed ? 'installed' : 'missing'}</span></div>
      <div class="t-ver">${esc(t.installed ? (t.version || 'version unknown') : ('package: ' + (t.distro_package || t.name)))}</div>
      <div class="t-cap">${esc((t.capabilities || []).join(' · '))}</div>
    </div>`).join('') || '<div class="muted small">No tools discovered.</div>';
  }
}

async function loadTools() {
  try {
    const data = await api('/api/tools');
    S.tools = data.tools || [];
    renderTools();
  } catch (e) { toast('Tool discovery failed: ' + e.message, true); }
}

async function loadWorkspace(path) {
  let doc;
  try {
    doc = await api('/api/workspace?path=' + encodeURIComponent(path || ''));
  } catch (e) {
    toast('Workspace error: ' + e.message, true);
    return;
  }
  if (doc.type === 'directory') {
    S.wsPath = (path || '').replace(/\/+$/, '');
    const wp = $('#ws-path');
    if (wp) wp.textContent = '/' + S.wsPath;
    const editorWrap = $('#ws-editor-wrap');
    if (editorWrap) editorWrap.hidden = true;
    const list = $('#ws-list');
    if (list) {
      const entries = doc.entries || [];
      list.innerHTML = entries.length ? entries.map((e) => {
        const isDir = e.endsWith('/');
        const clean = e.replace(/\/+$/, '');
        return `<div class="ws-entry" data-ws-path="${esc(clean)}" data-ws-dir="${isDir ? '1' : '0'}">
          <span class="ic">${isDir ? '▸' : '·'}</span><span>${esc(e)}</span></div>`;
      }).join('') : '<div class="muted small" style="padding:8px">Empty directory.</div>';
    }
  } else {
    S.wsFile = doc.path || path;
    const editorWrap = $('#ws-editor-wrap');
    if (editorWrap) editorWrap.hidden = false;
    const fn = $('#ws-file-name');
    if (fn) fn.textContent = S.wsFile + ` (${doc.total_lines || 0} lines)`;
    const editor = $('#ws-editor');
    if (editor) editor.value = (doc.lines || []).map((l) => l.text).join('\n');
  }
}

async function loadToolsPage() {
  if (S.state) {
    const r = $('#ws-root');
    if (r) r.textContent = S.state.workspace || '';
  }
  await loadTools();
  await loadPortableTools();
  await loadCapabilityMap();
  await loadWorkspace(S.wsPath || '');
}

/* ------------------------------ stats page ------------------------------ */
function renderStats() {
  const d = S.stats;
  if (!d) return;
  const st = d.store || {};
  const usage = d.usage || {};
  const cache = d.cache || {};
  const cards = [
    ['total', 'Assessments', st.assessments || 0, 'all time'],
    ['high', 'Findings', st.findings || 0, 'evidence-backed'],
    ['info', 'Evidence records', st.evidence || 0, 'append-only'],
    ['low', 'Sessions', st.sessions || 0, 'persisted'],
    ['med', 'Total tokens', usage.total_tokens || 0, 'model calls'],
    ['low', 'Cache hit ratio', Math.round((cache.hit_ratio || 0) * 100) + '%', `${cache.size || 0} entries`],
  ];
  const cardsEl = $('#stats-cards');
  if (cardsEl) cardsEl.innerHTML = cards.map(([cls, lab, val, sub]) => `
    <div class="stat-card ${cls}"><div class="label">${esc(lab)}</div>
      <div class="value">${typeof val === 'number' ? fmtNum(val) : esc(val)}</div>
      <div class="sub">${esc(sub)}</div></div>`).join('');
  const ub = $('#usage-body');
  if (ub) {
    const rows = Object.entries(usage.by_model || {});
    ub.innerHTML = rows.length ? rows.map(([model, u]) => `<tr>
      <td><code>${esc(model)}</code></td><td>${fmtNum(u.calls)}</td><td>${fmtNum(u.total_tokens)}</td>
      <td>${fmtNum(u.avg_latency_ms)} ms</td><td>${fmtNum(u.max_latency_ms)} ms</td></tr>`).join('')
      : '<tr><td colspan="5" class="muted">No model usage recorded yet. Run an assessment in Chat.</td></tr>';
  }
  const pb = $('#purpose-body');
  if (pb) {
    const rows = usage.by_purpose || [];
    pb.innerHTML = rows.length ? rows.map((u) => `<tr>
      <td><code>${esc(u.purpose || 'chat')}</code></td><td>${fmtNum(u.calls)}</td><td>${fmtNum(u.total_tokens)}</td>
      <td>${fmtNum(u.avg_latency_ms)} ms</td></tr>`).join('')
      : '<tr><td colspan="4" class="muted">No usage yet.</td></tr>';
  }
  const lb = $('#logs-body');
  if (lb) {
    const rows = d.logs || [];
    lb.innerHTML = rows.length ? rows.map((r) => `<tr>
      <td>${esc(fmtTime(r.ts))}</td><td><code>${esc(r.actor || '')}</code></td><td>${esc(r.action || '')}</td>
      <td style="word-break:break-word">${esc(r.detail || '')}</td></tr>`).join('')
      : '<tr><td colspan="4" class="muted">No audit entries yet.</td></tr>';
  }
}

async function loadStats() {
  try {
    S.stats = await api('/api/stats');
    renderStats();
  } catch (e) { toast('Could not load stats: ' + e.message, true); }
}

/* ------------------------------ autonomy page ------------------------------ */
function renderAutonomy() {
  const d = S.planner;
  const empty = $('#autonomy-empty');
  const body = $('#autonomy-body');
  if (!d) {
    if (empty) empty.hidden = false;
    if (body) body.hidden = true;
    return;
  }
  if (empty) empty.hidden = true;
  if (body) body.hidden = false;
  const a = d.assessment || {};
  const p = d.payload || {};
  const g = d.graph || {nodes: [], edges: []};
  const sum = $('#autonomy-summary');
  if (sum) {
    sum.innerHTML = `<div><b>${esc(a.objective || '')}</b> ${statusBadge(a.status)}</div>
      <div style="margin-top:6px">planner stop: <code>${esc(p.stop_reason || '—')}</code> · wake-ups <b>${p.wakeups || 0}</b> · no-progress <b>${p.no_progress || 0}</b>
      · graph <b>${g.nodes.length}</b> nodes / <b>${g.edges.length}</b> edges · traffic <b>${d.traffic_count || 0}</b> exchanges
      · intents <b>${JSON.stringify(d.intent_counts || {})}</b></div>`;
  }
  const todo = d.todo || [];
  const tEl = $('#autonomy-todo');
  if (tEl) tEl.innerHTML = todo.length ? todo.map((t) => `<div class="tl-row">
      <span class="tl-icon">${t.status === 'done' ? '✓' : t.status === 'failed' ? '!' : t.status === 'running' ? '●' : '○'}</span>
      <div class="tl-body"><div class="tl-top"><code>${esc(t.step_id)}</code>${statusBadge(t.status)}<span class="tl-right">${esc(t.owner || '')}</span></div>
      <div class="tl-obj">${esc(t.title || '')}${t.evidence_id ? ' · evidence <code>' + esc(t.evidence_id) + '</code>' : ''}</div></div></div>`).join('')
    : '<div class="muted small">No todolist steps yet.</div>';
  const tc = $('#autonomy-todo-count');
  if (tc) tc.textContent = todo.length ? `(${todo.length})` : '';
  const b = d.budget;
  const bEl = $('#autonomy-budget');
  if (bEl) {
    const line = (lab, used, cap) => `<div class="small">${esc(lab)}: <b>${fmtNum(used || 0)}</b>${cap ? ' / ' + fmtNum(cap) : ''}</div>`;
    bEl.innerHTML = b ? `<div class="stack" style="gap:4px">
        ${line('Turns', b.turns_used, b.max_turns)}${line('Tool calls', b.tool_calls_used, b.max_tool_calls)}
        ${line('Requests', b.requests_used, b.max_requests)}${line('Tokens', b.tokens_used, b.max_tokens)}
        <div class="small">Rate: ${esc(b.rate_per_sec || 0)}/s · host concurrency: ${esc(b.host_concurrency || 0)}${b.deadline ? ' · deadline ' + esc(fmtTime(b.deadline)) : ''}</div></div>`
      : '<div class="muted small">No budget row recorded (legacy assessment or not yet started).</div>';
  }
  const gEl = $('#autonomy-graph');
  if (gEl) {
    const nodeById = {};
    g.nodes.forEach((n) => { nodeById[n.id] = n; });
    const nodes = g.nodes.slice(0, 80).map((n) => `<div class="small"><code>${esc(n.id)}</code> ${esc(n.kind)} · ${esc(n.target || '')} · ${esc(n.node_key || '')}</div>`).join('');
    const edges = g.edges.slice(0, 120).map((e) => `<div class="small muted">${esc(e.src)} → ${esc(e.dst)} <b>${esc(e.relation)}</b>${e.evidence_id ? ' [' + esc(e.evidence_id) + ']' : ''}</div>`).join('');
    gEl.innerHTML = (nodes || '<div class="muted small">No graph nodes yet.</div>') +
      (edges ? '<div style="margin-top:8px">' + edges + '</div>' : '');
  }
  const gc = $('#autonomy-graph-count');
  if (gc) gc.textContent = `(${g.nodes.length} nodes · ${g.edges.length} edges)`;
  const intents = d.intents || [];
  const iEl = $('#autonomy-intents');
  if (iEl) iEl.innerHTML = intents.length ? `<div class="table-card flat"><table class="data-table"><thead><tr><th>Intent</th><th>Kind</th><th>Status</th><th>Target</th><th>Objective</th></tr></thead><tbody>` +
    intents.slice(0, 80).map((i) => `<tr><td><code>${esc(i.id)}</code></td><td>${esc(i.kind)}</td><td>${statusBadge(i.status)}</td><td>${esc(i.target || '')}</td><td>${esc((i.objective || '').slice(0, 100))}</td></tr>`).join('') +
    '</tbody></table></div>' : '<div class="muted small">No intents yet.</div>';
  const approvals = d.approvals || [];
  const apEl = $('#autonomy-approvals');
  if (apEl) apEl.innerHTML = approvals.length ? approvals.map((ap) => `<div class="tl-row">
      <span class="tl-icon">${ap.status === 'approved' ? '✓' : ap.status === 'denied' ? '✕' : '?'}</span>
      <div class="tl-body"><div class="tl-top"><code>${esc(ap.id)}</code>${statusBadge(ap.status)}<span class="tl-right">${esc(ap.tool || '')}</span></div>
      <div class="tl-obj"><code>${esc((ap.argv || []).join(' '))}</code> — ${esc(ap.reason || '')}</div>
      ${ap.status === 'pending' ? `<div class="msg-actions"><button class="btn btn-sm" data-approval-id="${esc(ap.id)}" data-decision="approved">Approve</button><button class="btn btn-sm btn-danger" data-approval-id="${esc(ap.id)}" data-decision="denied">Deny</button></div>` : ''}
      </div></div>`).join('') : '<div class="muted small">No approvals recorded.</div>';
  const findings = d.findings || [];
  const fEl = $('#autonomy-findings');
  if (fEl) fEl.innerHTML = findings.length ? findings.map((f) => `<div class="mini-finding">${sevBadge(f.severity)}
      <div style="min-width:0"><div class="finding-title">${esc(f.title || '')}</div>
      <div class="finding-sub"><code>${esc(f.id || '')}</code> · lifecycle ${esc(f.status || '—')} · retest ${esc(f.retest_state || '—')} · ${esc(f.asset || '')}</div>
      <div class="msg-actions"><button class="btn btn-sm" data-open-evidence="${esc(f.id || '')}">Evidence</button><button class="btn btn-sm" data-retest-fid="${esc(f.id || '')}">Retest</button></div></div></div>`).join('')
    : '<div class="muted small">No findings recorded.</div>';
  const denials = d.egress_denials || [];
  const dEl = $('#autonomy-denials');
  if (dEl) dEl.innerHTML = denials.length ? denials.slice(0, 60).map((r) => `<div class="small"><code>${esc(r.host)}:${esc(r.port || 0)}</code> — ${esc(r.reason || '')}</div>`).join('')
    : '<div class="muted small">No egress denials.</div>';
}

async function loadAutonomyList() {
  try {
    const data = await api('/api/planner?limit=50');
    S.plannerList = data.planner || [];
    const sel = $('#autonomy-assessment');
    if (sel) {
      const cur = sel.value;
      sel.innerHTML = '<option value="">Select assessment…</option>' + S.plannerList.map((a) =>
        `<option value="${esc(a.id)}">${esc(a.id)} — ${esc((a.objective || '').slice(0, 70))}</option>`).join('');
      if (cur && S.plannerList.some((a) => a.id === cur)) sel.value = cur;
    }
    const selAid = sel ? sel.value : '';
    if (selAid) await loadAutonomy(selAid);
    else { S.planner = null; renderAutonomy(); }
  } catch (e) { toast('Could not load planner list: ' + e.message, true); }
}

async function loadAutonomy(aid) {
  if (!aid) { S.planner = null; renderAutonomy(); return; }
  try {
    S.planner = await api('/api/planner/' + encodeURIComponent(aid));
    renderAutonomy();
  } catch (e) { toast('Could not load planner state: ' + e.message, true); }
}

/* ------------------------------ traces & traffic ------------------------------ */
function renderTraces() {
  const body = $('#traces-body');
  const empty = $('#traces-empty');
  if (body) {
    body.innerHTML = S.traces.map((t) => `<tr>
      <td><code>${esc(t.id)}</code></td><td>${esc(fmtTime(t.start_ts))}</td><td>${esc(t.kind || '')}</td>
      <td>${esc(t.worker || '')} / <code>${esc(t.tool || '')}</code></td>
      <td style="word-break:break-word">${esc((t.target || '').slice(0, 120))}</td>
      <td>${statusBadge(t.status)}</td>
      <td style="word-break:break-word">${esc((t.preview || '').replace(/\s+/g, ' ').slice(0, 180))}</td></tr>`).join('');
  }
  if (empty) empty.hidden = S.traces.length > 0;
  const tb = $('#traffic-body');
  if (tb) {
    tb.innerHTML = S.traffic.length ? S.traffic.map((x) => `<tr>
      <td><code>${esc(x.id)}</code></td><td>${esc(fmtTime(x.created))}</td><td>${esc(x.method || '')}</td>
      <td>${esc(x.status || 0)}</td><td style="word-break:break-word">${esc(x.url || '')}</td>
      <td><code>${esc(x.trace_id || '-')}</code></td>
      <td><button class="btn btn-sm" data-traffic-id="${esc(x.id)}">View</button></td></tr>`).join('')
      : '<tr><td colspan="7" class="muted small">No captured HTTP exchanges yet.</td></tr>';
  }
}

async function loadTraffic(aid) {
  try {
    const data = await api('/api/traffic?limit=100' + (aid ? '&assessment=' + encodeURIComponent(aid) : ''));
    S.traffic = data.exchanges || [];
    renderTraces();
  } catch (e) { toast('Could not load traffic: ' + e.message, true); }
}

async function loadTraces() {
  const q = ($('#trace-query') && $('#trace-query').value || '').trim();
  const aid = ($('#trace-assessment') && $('#trace-assessment').value || '').trim();
  const kind = ($('#trace-kind') && $('#trace-kind').value || '').trim();
  try {
    const params = new URLSearchParams({limit: '150'});
    if (q) params.set('query', q);
    if (aid) params.set('assessment', aid);
    if (kind) params.set('kind', kind);
    const data = await api('/api/traces?' + params.toString());
    S.traces = data.traces || [];
    await loadTraffic(aid);
    renderTraces();
  } catch (e) { toast('Could not load traces: ' + e.message, true); }
}

async function showTrafficDetail(id) {
  const card = $('#traffic-detail-card');
  const box = $('#traffic-detail');
  const lab = $('#traffic-detail-id');
  if (!box) return;
  try {
    const ex = await api('/api/traffic/' + encodeURIComponent(id));
    if (card) card.hidden = false;
    if (lab) lab.textContent = ex.id || id;
    const hdr = (h) => JSON.stringify(h || {}, null, 2);
    box.innerHTML = `<div class="small"><b>${esc(ex.method)} ${esc(ex.url)}</b> → HTTP ${esc(ex.status)} · ${esc(ex.duration_ms || 0)} ms · source ${esc(ex.source || '')}</div>
      <h4>Request headers</h4><pre class="pre-box">${esc(hdr(ex.req_headers))}</pre>
      <h4>Request body</h4><pre class="pre-box">${esc(ex.req_body || '')}</pre>
      <h4>Response headers</h4><pre class="pre-box">${esc(hdr(ex.resp_headers))}</pre>
      <h4>Response body</h4><pre class="pre-box">${esc(ex.resp_body || '')}</pre>`;
  } catch (e) { toast('Could not load exchange: ' + e.message, true); }
}

/* ------------------------------ extensions page ------------------------------ */
function renderExtensions() {
  const d = S.extensions;
  if (!d) return;
  const skills = d.skills || [];
  const sk = $('#ext-skills');
  if (sk) sk.innerHTML = skills.length ? skills.map((s) => `<div class="mini-finding"><span class="tag">skill</span>
      <div style="min-width:0"><div class="finding-title">${esc(s.name)}</div>
      <div class="finding-sub">${esc(s.description || '')}${s.always ? ' · always' : ''}${s.tools && s.tools.length ? ' · tools: ' + esc(s.tools.join(', ')) : ''}${s.targets && s.targets.length ? ' · targets: ' + esc(s.targets.join(', ')) : ''}</div></div></div>`).join('')
    : '<div class="muted small">No skills loaded. Drop markdown/JSON skill files in a skills directory (see AGENTIC_KALI_SKILLS_DIR).</div>';
  const sd = $('#ext-skill-dirs');
  if (sd) sd.textContent = (d.skill_dirs || []).join(' · ');
  const mcp = d.mcp_servers || [];
  const me = $('#ext-mcp');
  if (me) me.innerHTML = mcp.length ? mcp.map((m) => `<div class="mini-finding"><span class="tag">${esc(m.transport)}</span>
      <div style="min-width:0"><div class="finding-title">${esc(m.name)}</div>
      <div class="finding-sub">${esc(m.description || '')}${m.url ? ' · ' + esc(m.url) : ''}${m.command ? ' · ' + esc(m.command) : ''}${m.allowed_tools && m.allowed_tools.length ? ' · allowed: ' + esc(m.allowed_tools.join(', ')) : ''}</div></div></div>`).join('')
    : '<div class="muted small">No MCP servers configured. Every MCP tool call requires an exact-argv approval decision.</div>';
  const plugins = d.plugins || [];
  const ps = $('#ext-plugins-state');
  if (ps) ps.textContent = d.plugins_enabled ? 'enabled' : 'disabled by default (AGENTIC_KALI_ENABLE_PLUGINS=1)';
  const pe = $('#ext-plugins');
  if (pe) pe.innerHTML = plugins.length ? plugins.map((p) => `<div class="small"><code>${esc(p.name)}</code> — ${esc(p.value)}</div>`).join('')
    : '<div class="muted small">No worker plugin entry points installed in group <code>agentic_kali.workers</code>.</div>';
  const mem = d.memory || [];
  const ml = $('#ext-memory');
  if (ml) ml.innerHTML = mem.length ? `<div class="table-card flat"><table class="data-table"><thead><tr><th>ID</th><th>Scope</th><th>Key</th><th>Note</th></tr></thead><tbody>` +
    mem.slice(0, 80).map((m) => `<tr><td><code>${esc(m.id || '')}</code></td><td>${esc(m.scope || '')}</td><td>${esc(m.mem_key || '')}</td><td style="word-break:break-word">${esc((m.content || '').slice(0, 240))}</td></tr>`).join('') +
    '</tbody></table></div>' : '<div class="muted small">No shared memory notes yet.</div>';
}

async function loadExtensions() {
  try {
    S.extensions = await api('/api/extensions');
    renderExtensions();
  } catch (e) { toast('Could not load extensions: ' + e.message, true); }
}

/* ------------------------------ portable tool manager ------------------------------ */
async function loadPortableTools() {
  const q = ($('#portable-search') && $('#portable-search').value || '').trim();
  try {
    const data = await api('/api/tools/portable' + (q ? '?query=' + encodeURIComponent(q) : ''));
    S.portableTools = data;
    const mh = $('#portable-manifest-hash');
    if (mh) mh.textContent = data.manifest_sha256 ? ' manifest ' + data.manifest_sha256.slice(0, 12) : '';
    const body = $('#portable-tools-body');
    if (body) {
      const rows = data.tools || [];
      body.innerHTML = rows.length ? rows.map((t) => {
        const state = t.installed_portable ? 'portable' : (t.installed ? 'system' : (t.installable ? 'installable' : 'unpinned'));
        return `<tr><td><b>${esc(t.name)}</b><div class="finding-sub">${esc(t.description || '')}</div></td>
          <td>${statusBadge(state)}</td><td>${esc(t.version || '—')}</td><td>${esc(t.trust_tier || '')}</td>
          <td><code>${esc(t.binary || '')}</code></td>
          <td>${t.installed_portable
            ? `<button class="btn btn-sm" data-portable-verify="${esc(t.name)}">Verify</button> <button class="btn btn-sm btn-danger" data-portable-remove="${esc(t.name)}">Remove</button>`
            : (t.installable ? `<button class="btn btn-sm" data-portable-install="${esc(t.name)}">Install</button>` : '<span class="muted small">needs pin</span>')}</td></tr>`;
      }).join('') : '<tr><td colspan="6" class="muted small">No portable manifest entries matched.</td></tr>';
    }
  } catch (e) { toast('Could not load portable tools: ' + e.message, true); }
}

function showPortableResult(obj) {
  const pre = $('#portable-result');
  if (!pre) return;
  pre.hidden = false;
  pre.textContent = JSON.stringify(obj, null, 2);
}

async function portableAction(kind, name) {
  try {
    let res;
    if (kind === 'install') {
      if (!confirm(`Install pinned portable tool "${name}"?\n\nIt will be downloaded over HTTPS from the pinned trusted source, sha256-verified, safely extracted into the managed tools root, and only executed inside the sandbox.`)) return;
      res = await api('/api/tools/install', {method: 'POST', body: {name, approved: true}});
    } else if (kind === 'verify') {
      res = await api('/api/tools/verify', {method: 'POST', body: {name}});
    } else {
      if (!confirm(`Remove managed portable tool "${name}" from the tools root?`)) return;
      res = await api('/api/tools/remove', {method: 'POST', body: {name}});
    }
    showPortableResult(res);
    toast(`Portable tool ${kind}: ${res.status || (res.ok ? 'ok' : 'done')}`);
    await loadPortableTools();
  } catch (e) { toast(e.message, true); showPortableResult({error: e.message}); }
}

/* ------------------------------ capability map & resolution ladder ------------------------------ */
async function loadCapabilityMap() {
  const body = $('#capability-body');
  if (!body) return;
  try {
    const data = await api('/api/tools/capabilities');
    const caps = data.capabilities || {};
    const rows = Object.entries(caps);
    body.innerHTML = rows.length ? rows.map(([name, c]) => `<tr>
      <td><b>${esc(name)}</b></td><td><code>${esc(c.primary || '—')}</code></td>
      <td><code>${esc(c.portable_fallback || '—')}</code></td><td><code>${esc(c.package_fallback || '—')}</code></td>
      <td><code>${esc(c.alternative_tool || '—')}</code></td><td>${esc(c.alternative_technique || '—')}</td></tr>`).join('')
      : '<tr><td colspan="6" class="muted small">Capability map unavailable.</td></tr>';
  } catch (e) {
    body.innerHTML = `<tr><td colspan="6" class="muted small">Could not load capability map: ${esc(e.message)}</td></tr>`;
  }
}

async function runPackageSearch() {
  const q = ($('#package-search-q') && $('#package-search-q').value || '').trim();
  if (!q) { toast('Enter a package query', true); return; }
  const pre = $('#package-search-result');
  if (pre) { pre.hidden = false; pre.textContent = 'Searching…'; }
  try {
    const res = await api('/api/tools/package-search?q=' + encodeURIComponent(q));
    if (pre) pre.textContent = JSON.stringify(res, null, 2);
  } catch (e) {
    if (pre) pre.textContent = JSON.stringify({error: e.message}, null, 2);
    toast(e.message, true);
  }
}

async function runToolLadder() {
  const name = ($('#ladder-name') && $('#ladder-name').value || '').trim();
  if (!name) { toast('Enter a tool name', true); return; }
  const capability = ($('#ladder-capability') && $('#ladder-capability').value || '').trim();
  const argvRaw = ($('#ladder-argv') && $('#ladder-argv').value || '').trim();
  const argv = argvRaw ? [name, ...argvRaw.split(/\s+/)] : null;
  const approvedInstall = !!($('#ladder-allow-install') && $('#ladder-allow-install').checked);
  const approvedSudo = !!($('#ladder-allow-sudo') && $('#ladder-allow-sudo').checked);
  const needsRoot = !!($('#ladder-needs-root') && $('#ladder-needs-root').checked);
  if (approvedInstall && !confirm(`Allow Cyber Agent to install "${name}" if the ladder reaches T1 (pinned portable) or T3 (package repository)?`)) return;
  if (approvedSudo && !confirm(`Approve CAUTION privileged actions for "${name}"? DESTRUCTIVE commands are always refused and sudo prompts natively on the terminal.`)) return;
  const pre = $('#ladder-result');
  if (pre) { pre.hidden = false; pre.textContent = 'Resolving through the ladder…'; }
  try {
    const res = await api('/api/tools/resolve', {method: 'POST', body: {
      name, capability, argv, approved_install: approvedInstall,
      approved_sudo: approvedSudo, needs_root: needsRoot}});
    if (pre) pre.textContent = JSON.stringify(res, null, 2);
    toast(`Tool ladder: rung ${res.rung} → ${res.status}`);
  } catch (e) {
    if (pre) pre.textContent = JSON.stringify({error: e.message}, null, 2);
    toast(e.message, true);
  }
}

/* ------------------------------ navigation ------------------------------ */
const VIEWS = ['chat', 'tasks', 'findings', 'sessions', 'models', 'tools', 'autonomy', 'soc', 'traces', 'extensions', 'stats'];
function setView(view, replace = false) {
  if (!VIEWS.includes(view)) view = 'chat';
  S.route = view;
  $$('.view').forEach((v) => v.classList.toggle('active', v.id === 'view-' + view));
  $$('.nav-item').forEach((b) => b.classList.toggle('active', b.dataset.view === view));
  if (replace) history.replaceState(null, '', '#' + view);
  else if (location.hash !== '#' + view) history.replaceState(null, '', '#' + view);
  if (view === 'chat') { renderConvList(); scrollChat(); }
  if (view === 'tasks') loadAssessments();
  if (view === 'findings') loadFindings();
  if (view === 'sessions') loadSessionsPage();
  if (view === 'models') loadModels(false);
  if (view === 'tools') loadToolsPage();
  if (view === 'autonomy') loadAutonomyList();
  if (view === 'soc') loadSoc();
  if (view === 'traces') loadTraces();
  if (view === 'extensions') loadExtensions();
  if (view === 'stats') loadStats();
}

window.openReport = (aid) => {
  if (aid) window.open('/api/report/' + encodeURIComponent(aid) + '?format=html', '_blank');
};
window.openEvidence = (fid) => {
  if (fid) window.open('/findings/' + encodeURIComponent(fid) + '/evidence', '_blank');
};
window.openFindingsFor = (aid) => {
  S.findingFilter.aid = aid || '';
  S.findingFilter.sev = 'all';
  S.findingFilter.q = '';
  const si = $('#finding-search'); if (si) si.value = '';
  setView('findings');
};
window.openTasksFor = (aid) => {
  S.selectedAssessment = aid || '';
  setView('tasks');
};

/* ------------------------------ bindings ------------------------------ */
function bindGlobalUI() {
  $$('.nav-item').forEach((b) => b.addEventListener('click', () => setView(b.dataset.view)));
  window.addEventListener('hashchange', () => {
    const v = (location.hash || '').replace('#', '');
    if (VIEWS.includes(v) && v !== S.route) setView(v, true);
  });
  const themeBtn = $('#btn-theme');
  if (themeBtn) themeBtn.addEventListener('click', () => {
    const cur = document.documentElement.dataset.theme === 'dark' ? 'light' : 'dark';
    document.documentElement.dataset.theme = cur;
    localStorage.setItem('ak-theme-v2', cur);
  });

  // chat
  const newBtn = $('#btn-new-chat');
  if (newBtn) newBtn.addEventListener('click', () => { newConversation(); });
  const newBtn2 = $('#btn-new-session-page');
  if (newBtn2) newBtn2.addEventListener('click', () => { newConversation(); setView('chat'); });
  const clearHistBtn = $('#btn-clear-history');
  if (clearHistBtn) clearHistBtn.addEventListener('click', async () => {
    if (!window.confirm('Delete ALL saved conversations, findings, reports and evidence? This cannot be undone.')) return;
    try {
      const res = await api('/api/history/clear', {method: 'POST', body: {}});
      const d = res.deleted || {};
      toast(`History cleared: ${d.sessions || 0} conversation(s), ${d.findings || 0} finding(s), ${d.assessments || 0} assessment(s)`);
      cancelAllJobs();
      newConversation();
      try { await loadState(); } catch (e) { /* ignore */ }
      renderSessionsPage();
      toast('All history cleared');
    } catch (e) { toast(e.message, true); }
  });
  const convList = $('#conv-list');
  if (convList) convList.addEventListener('click', (ev) => {
    const item = ev.target.closest('.conv-item');
    if (item) openSession(item.dataset.id);
  });
  const input = $('#chat-input');
  const sendBtn = $('#btn-send');
  if (sendBtn) sendBtn.addEventListener('click', () => sendMessage());
  if (input) {
    input.addEventListener('input', () => { autoGrow(); renderSlashPopup(); });
    input.addEventListener('keydown', (ev) => {
      const popup = $('#slash-popup');
      if (popup && !popup.hidden && S._slashMatches && S._slashMatches.length) {
        if (ev.key === 'Tab') {
          ev.preventDefault();
          applySlashCommand(S._slashMatches[0][0]);
          return;
        }
        if (ev.key === 'Escape') { ev.preventDefault(); hideSlashPopup(); return; }
      }
      if (ev.key === 'Enter' && !ev.shiftKey) {
        ev.preventDefault();
        hideSlashPopup();
        sendMessage();
      }
    });
    input.addEventListener('paste', async (ev) => {
      const files = ev.clipboardData && ev.clipboardData.files;
      if (files && files.length) { ev.preventDefault(); await addFiles(files); }
    });
  }
  // attachments: button, picker, drag & drop
  const btnAttach = $('#btn-attach');
  const fileInput = $('#file-input');
  if (btnAttach && fileInput) {
    btnAttach.addEventListener('click', () => fileInput.click());
    fileInput.addEventListener('change', async () => {
      await addFiles(fileInput.files);
      fileInput.value = '';
    });
  }
  const attachBar = $('#attach-bar');
  if (attachBar) attachBar.addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-att-remove]');
    if (!b) return;
    const i = Number(b.dataset.attRemove);
    if (Number.isInteger(i) && i >= 0) { S.attachments.splice(i, 1); renderAttachBar(); }
  });
  let dragDepth = 0;
  const dropOverlay = $('#drop-overlay');
  const dragHasFiles = (ev) => !!(ev.dataTransfer && Array.from(ev.dataTransfer.types || []).includes('Files'));
  window.addEventListener('dragenter', (ev) => {
    if (!dragHasFiles(ev)) return;
    ev.preventDefault(); dragDepth++;
    if (dropOverlay) dropOverlay.hidden = false;
  });
  window.addEventListener('dragover', (ev) => {
    if (!dragHasFiles(ev)) return;
    ev.preventDefault();
    try { ev.dataTransfer.dropEffect = 'copy'; } catch (e) { /* ignore */ }
  });
  window.addEventListener('dragleave', (ev) => {
    if (!dragHasFiles(ev)) return;
    dragDepth = Math.max(0, dragDepth - 1);
    if (!dragDepth && dropOverlay) dropOverlay.hidden = true;
  });
  window.addEventListener('drop', async (ev) => {
    if (!dragHasFiles(ev)) return;
    ev.preventDefault(); dragDepth = 0;
    if (dropOverlay) dropOverlay.hidden = true;
    await addFiles(ev.dataTransfer.files);
  });
  // queued message bar: edit / delete
  const qbar = $('#queued-bar');
  if (qbar) qbar.addEventListener('click', (ev) => {
    const editBtn = ev.target.closest('[data-q-edit]');
    const delBtn = ev.target.closest('[data-q-del]');
    if (!editBtn && !delBtn) return;
    const key = currentConvKey();
    const list = S.queued[key] || [];
    const idx = Number(editBtn ? editBtn.dataset.qEdit : delBtn.dataset.qDel);
    const item = list[idx];
    if (!item) return;
    list.splice(idx, 1);
    if (!list.length) delete S.queued[key];
    if (editBtn) {
      const ta = $('#chat-input');
      if (ta) { ta.value = item.text || ''; autoGrow(); ta.focus(); }
      S.attachments = (item.attachments || []).slice();
      renderAttachBar();
      toast('Queued message moved to the input for editing');
    } else {
      toast('Queued message deleted');
    }
    renderQueuedBar();
  });
  // send-while-working modal: 1) queue 2) interrupt/send now 3) edit / delete
  const busyModal = $('#busy-modal');
  if (busyModal) {
    const qBtn = $('#busy-queue');
    const nowBtn = $('#busy-now');
    const editBtn = $('#busy-edit');
    const delBtn = $('#busy-delete');
    const closeBtn = $('#busy-close');
    if (closeBtn) closeBtn.addEventListener('click', closeBusyModal);
    if (qBtn) qBtn.addEventListener('click', () => {
      const pending = S.pendingSend;
      if (!pending) { closeBusyModal(); return; }
      const key = pending.key || currentConvKey();
      queuedFor(key).push({id: 'q' + Date.now(), text: pending.text, attachments: pending.attachments || []});
      const ta = $('#chat-input');
      if (ta && ta.value.trim() === pending.text) { ta.value = ''; autoGrow(); }
      clearAttachments();
      renderQueuedBar();
      closeBusyModal();
      toast('Queued — it will be sent automatically after the agent finishes');
    });
    if (nowBtn) nowBtn.addEventListener('click', async () => {
      const pending = S.pendingSend;
      if (!pending) { closeBusyModal(); return; }
      closeBusyModal();
      await interruptAndSend(pending);
    });
    if (editBtn) editBtn.addEventListener('click', () => {
      const pending = S.pendingSend;
      if (!pending) { closeBusyModal(); return; }
      const ta = $('#chat-input');
      if (ta) {
        if (ta.value.trim() !== pending.text) ta.value = pending.text;
        autoGrow(); ta.focus();
      }
      S.attachments = (pending.attachments || []).slice();
      renderAttachBar();
      closeBusyModal();
    });
    if (delBtn) delBtn.addEventListener('click', () => {
      const ta = $('#chat-input');
      if (ta) { ta.value = ''; autoGrow(); }
      clearAttachments();
      closeBusyModal();
      toast('Message deleted');
    });
  }
  const slashPopup = $('#slash-popup');
  if (slashPopup) slashPopup.addEventListener('mousedown', (ev) => {
    const item = ev.target.closest('.slash-item');
    if (!item) return;
    ev.preventDefault();
    applySlashCommand(item.dataset.cmd);
  });
  const empty = $('#chat-empty');
  if (empty) empty.addEventListener('click', (ev) => {
    const chip = ev.target.closest('.chip');
    if (!chip) return;
    const prompt = chip.dataset.prompt || '';
    if (prompt) sendMessage(prompt);
  });
  const qr = $('#quick-replies');
  if (qr) qr.addEventListener('click', (ev) => {
    const btn = ev.target.closest('.quick-btn');
    if (!btn) return;
    const item = (qr._items || [])[Number(btn.dataset.q)];
    if (!item) return;
    if (item.send) sendMessage(item.send);
    else setQuickReplies([]);
  });
  // global action buttons (open report/findings/tasks) generated in messages/tables
  document.addEventListener('click', (ev) => {
    const r = ev.target.closest('[data-open-report]');
    if (r) { ev.preventDefault(); ev.stopPropagation(); window.openReport(r.dataset.openReport); return; }
    const f = ev.target.closest('[data-open-findings]');
    if (f) { ev.preventDefault(); ev.stopPropagation(); window.openFindingsFor(f.dataset.openFindings); return; }
    const t = ev.target.closest('[data-open-tasks]');
    if (t) { ev.preventDefault(); ev.stopPropagation(); window.openTasksFor(t.dataset.openTasks); return; }
    const evb = ev.target.closest('[data-open-evidence]');
    if (evb) { ev.preventDefault(); ev.stopPropagation(); window.openEvidence(evb.dataset.openEvidence); return; }
    // copy button on fenced code blocks
    const cp = ev.target.closest('.md-copy');
    if (cp) {
      ev.preventDefault(); ev.stopPropagation();
      const box = cp.closest('.md-code');
      const code = box ? box.querySelector('code') : null;
      if (!code) return;
      const text = code.textContent;
      const done = () => { const old = cp.textContent; cp.textContent = 'Copied'; setTimeout(() => { cp.textContent = old; }, 1400); };
      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(done).catch(() => {});
      } else {
        const ta = document.createElement('textarea');
        ta.value = text; document.body.appendChild(ta); ta.select();
        try { document.execCommand('copy'); done(); } catch (e) {}
        ta.remove();
      }
      return;
    }
  });

  // selectors
  const selModel = $('#sel-model');
  if (selModel) selModel.addEventListener('change', async () => {
    try {
      const res = await api('/api/models/prefer', {method: 'POST', body: {name: selModel.value}});
      S.models.preferred = selModel.value;
      (S.models.providers || []).forEach((p) => { p.preferred = p.name === selModel.value; });
      if (S.state) S.state.models.preferred = selModel.value;
      toast('Pinned preferred model: ' + selModel.value + ' (failover still applies)' + handoffSuffix(res));
      renderSidebar();
      if (S.route === 'models') renderModelsPage();
    } catch (e) { toast(e.message, true); }
  });
  const selEffort = $('#sel-effort');
  if (selEffort) selEffort.addEventListener('change', async () => {
    await applyEffortTier(selEffort.value);
  });
  // Ctrl+Shift+E / Ctrl+Shift+Up/Down: cycle reasoning effort for the main
  // agent and every sub-agent (API, Colab or local model).
  document.addEventListener('keydown', (ev) => {
    if (!ev.ctrlKey || !ev.shiftKey || ev.altKey || ev.metaKey) return;
    const k = String(ev.key || '').toLowerCase();
    if (k === 'e' || k === 'arrowup' || k === 'arrowright') {
      ev.preventDefault(); cycleEffortTier(1);
    } else if (k === 'arrowdown' || k === 'arrowleft') {
      ev.preventDefault(); cycleEffortTier(-1);
    }
  });
  const selPerm = $('#sel-permission');
  if (selPerm) selPerm.addEventListener('change', async () => {
    try {
      await api('/api/permission', {method: 'POST', body: {permission: selPerm.value}});
      if (S.state) S.state.permission = selPerm.value;
      if (S.models) S.models.permission = selPerm.value;
      toast('Permission mode: ' + selPerm.value);
      if (S.route === 'models') renderModelsPage();
    } catch (e) { toast(e.message, true); }
  });

  // findings
  const fSev = $('#finding-sev');
  if (fSev) fSev.addEventListener('click', (ev) => {
    const b = ev.target.closest('.seg-btn');
    if (!b) return;
    S.findingFilter.sev = b.dataset.sev || 'all';
    renderFindings();
  });
  const fSearch = $('#finding-search');
  if (fSearch) fSearch.addEventListener('input', () => {
    S.findingFilter.q = fSearch.value || '';
    renderFindings();
  });
  const fAssess = $('#finding-assessment');
  if (fAssess) fAssess.addEventListener('change', () => {
    S.findingFilter.aid = fAssess.value || '';
    renderFindings();
  });
  const fBody = $('#findings-body');
  if (fBody) fBody.addEventListener('click', (ev) => {
    if (ev.target.closest('button:not(.chev), a')) return;
    const row = ev.target.closest('tr.data-row');
    if (!row) return;
    const detail = row.nextElementSibling;
    if (detail && detail.classList.contains('detail-row')) {
      detail.hidden = !detail.hidden;
      const chev = row.querySelector('.chev');
      if (chev) chev.textContent = detail.hidden ? '▸' : '▾';
    }
  });
  const rf = $('#btn-refresh-findings');
  if (rf) rf.addEventListener('click', loadFindings);
  const ef = $('#btn-export-findings');
  if (ef) ef.addEventListener('click', () => {
    const aid = (S.assessments[0] && S.assessments[0].id) || (S.findings[0] && S.findings[0].assessment_id);
    if (aid) window.openReport(aid); else toast('No report yet — run an assessment first.', true);
  });

  // tasks
  const rt = $('#btn-refresh-tasks');
  if (rt) rt.addEventListener('click', loadAssessments);
  const alist = $('#assessment-list');
  if (alist) alist.addEventListener('click', (ev) => {
    const card = ev.target.closest('.task-card');
    if (!card) return;
    S.selectedAssessment = card.dataset.id;
    renderAssessmentList();
    loadAssessmentDetail(S.selectedAssessment);
  });

  // sessions page
  const sbody = $('#sessions-body');
  if (sbody) sbody.addEventListener('click', async (ev) => {
    const btn = ev.target.closest('button[data-sess-action]');
    if (!btn) return;
    const id = btn.dataset.id;
    const action = btn.dataset.sessAction;
    const sess = S.sessions.find((s) => s.id === id) || {};
    if (action === 'open') {
      await openSession(id);
      setView('chat');
    } else if (action === 'findings') {
      const latestAid = (sess.assessment_ids && sess.assessment_ids.length) ? sess.assessment_ids[sess.assessment_ids.length - 1] : '';
      if (latestAid) window.openFindingsFor(latestAid); else toast('No findings linked to this session.');
    } else if (action === 'rename') {
      const title = window.prompt('New conversation title:', sess.title || '');
      if (!title || !title.trim()) return;
      try {
        await api('/api/sessions/' + encodeURIComponent(id) + '/rename', {method: 'POST', body: {title: title.trim()}});
        toast('Session renamed');
        await loadSessionsPage();
        if (S.sessionId === id) { S.title = title.trim(); }
      } catch (e) { toast(e.message, true); }
    } else if (action === 'delete') {
      const nf = sess.finding_count || 0;
      const msg = 'Delete conversation "' + (sess.title || id) + '"' +
        (nf ? ' AND its ' + nf + ' finding(s) + report(s)' : '') +
        '? This cannot be undone.';
      if (!window.confirm(msg)) return;
      try {
        const res = await api('/api/sessions/' + encodeURIComponent(id), {method: 'DELETE'});
        toast('Conversation deleted' + (res.deleted_findings ? ' with ' + res.deleted_findings + ' finding(s)' : ''));
        const rj = (S.running || {})[id];
        if (rj) { rj.finished = true; if (rj.timer) clearTimeout(rj.timer); delete S.running[id]; }
        if (S.sessionId === id) newConversation();
        await refreshSessions();
        try { await loadState(); } catch (e) { /* ignore */ }
        renderSessionsPage();
        if (S.route === 'findings') loadFindings();
        if (S.route === 'tasks') loadAssessments();
      } catch (e) { toast(e.message, true); }
    }
  });

  // models
  const rm = $('#btn-refresh-models');
  if (rm) rm.addEventListener('click', () => loadModels(true));
  const pgrid = $('#providers-grid');
  if (pgrid) pgrid.addEventListener('click', async (ev) => {
    const pref = ev.target.closest('[data-model-prefer]');
    if (pref) {
      try {
        const res = await api('/api/models/prefer', {method: 'POST', body: {name: pref.dataset.modelPrefer}});
        toast('Pinned preferred model: ' + pref.dataset.modelPrefer + handoffSuffix(res));
        await loadModels(false);
      } catch (e) { toast(e.message, true); }
      return;
    }
    const rem = ev.target.closest('[data-model-remove]');
    if (rem) {
      if (!window.confirm('Remove saved server "' + rem.dataset.modelRemove + '"?')) return;
      try {
        await api('/api/models/remove', {method: 'POST', body: {name: rem.dataset.modelRemove}});
        toast('Removed ' + rem.dataset.modelRemove);
        await loadModels(true);
        try { S.state = await api('/api/state'); renderSidebar(); } catch (e) {}
      } catch (e) { toast(e.message, true); }
    }
  });
  const connectForm = $('#connect-form');
  if (connectForm) connectForm.addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const btn = $('#connect-submit');
    const url = $('#connect-url').value.trim();
    const name = $('#connect-name').value.trim();
    const key = $('#connect-key').value;
    if (!url) { toast('Enter a server URL first', true); return; }
    btn.disabled = true; btn.textContent = 'Probing…';
    try {
      const res = await api('/api/models/connect', {method: 'POST', body: {url, name, api_key: key}});
      if (res.ok) toast('Connected ' + (res.provider.name || name) + ' — ' + (res.provider.model || 'model detected') + handoffSuffix(res));
      else toast('Saved, but probe failed: ' + ((res.provider && res.provider.error) || 'no response'), true);
      connectForm.reset();
      S.models = res.models || S.models;
      renderModelsPage(); renderSelectors(); renderSidebar();
    } catch (e) { toast(e.message, true); }
    finally { btn.disabled = false; btn.textContent = 'Connect & probe'; }
  });
  const me = $('#models-effort');
  if (me) me.addEventListener('change', async () => {
    await applyEffortTier(me.value);
    renderSelectors();
  });
  const mp = $('#models-permission');
  if (mp) mp.addEventListener('change', async () => {
    try {
      await api('/api/permission', {method: 'POST', body: {permission: mp.value}});
      if (S.state) S.state.permission = mp.value;
      if (S.models) S.models.permission = mp.value;
      toast('Permission mode: ' + mp.value);
      renderSelectors();
    } catch (e) { toast(e.message, true); }
  });
  const sset = $('#btn-set-search-provider');
  if (sset) sset.addEventListener('click', async () => {
    const sel = $('#search-provider-select');
    if (!sel) return;
    try {
      await api('/api/search-provider', {method: 'POST', body: {selection: sel.value}});
      toast('Websearch provider selection: ' + sel.value);
      await loadModels(true);
    } catch (e) { toast(e.message, true); }
  });

  // tools & workspace
  const rtool = $('#btn-refresh-tools');
  if (rtool) rtool.addEventListener('click', loadToolsPage);
  const wslist = $('#ws-list');
  if (wslist) wslist.addEventListener('click', (ev) => {
    const entry = ev.target.closest('.ws-entry');
    if (!entry) return;
    const p = entry.dataset.wsPath || '';
    const full = S.wsPath ? S.wsPath + '/' + p : p;
    loadWorkspace(full);
  });
  const up = $('#btn-ws-up');
  if (up) up.addEventListener('click', () => {
    const parts = (S.wsPath || '').split('/').filter(Boolean);
    parts.pop();
    loadWorkspace(parts.join('/'));
  });
  const save = $('#btn-ws-save');
  if (save) save.addEventListener('click', async () => {
    if (!S.wsFile) { toast('No file open', true); return; }
    try {
      const res = await api('/api/workspace/write', {method: 'POST', body: {path: S.wsFile, content: $('#ws-editor').value}});
      toast('Saved ' + res.path + ' (' + res.bytes + ' bytes)');
    } catch (e) { toast(e.message, true); }
  });
  const ws = $('#btn-websearch');
  if (ws) ws.addEventListener('click', doWebsearch);
  const wsq = $('#websearch-q');
  if (wsq) wsq.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); doWebsearch(); } });
  const wf = $('#btn-webfetch');
  if (wf) wf.addEventListener('click', doWebfetch);
  const wfu = $('#webfetch-url');
  if (wfu) wfu.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); doWebfetch(); } });
  const sh = $('#btn-shell');
  if (sh) sh.addEventListener('click', doShell);
  const shc = $('#shell-cmd');
  if (shc) shc.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); doShell(); } });
  const rs = $('#btn-refresh-stats');
  if (rs) rs.addEventListener('click', loadStats);
  // autonomy / traces / extensions / portable tools
  const ra = $('#btn-refresh-autonomy');
  if (ra) ra.addEventListener('click', loadAutonomyList);
  const asel = $('#autonomy-assessment');
  if (asel) asel.addEventListener('change', () => loadAutonomy(asel.value));
  const rt2 = $('#btn-refresh-traces');
  if (rt2) rt2.addEventListener('click', loadTraces);
  const bst = $('#btn-search-traces');
  if (bst) bst.addEventListener('click', loadTraces);
  const tq = $('#trace-query');
  if (tq) tq.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); loadTraces(); } });
  const rex = $('#btn-refresh-extensions');
  if (rex) rex.addEventListener('click', loadExtensions);
  const psearch = $('#btn-portable-refresh');
  if (psearch) psearch.addEventListener('click', loadPortableTools);
  const pq = $('#portable-search');
  if (pq) pq.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); loadPortableTools(); } });
  const blr = $('#btn-ladder-resolve');
  if (blr) blr.addEventListener('click', runToolLadder);
  const lrn = $('#ladder-name');
  if (lrn) lrn.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); runToolLadder(); } });
  const bps = $('#btn-package-search');
  if (bps) bps.addEventListener('click', runPackageSearch);
  const psq = $('#package-search-q');
  if (psq) psq.addEventListener('keydown', (ev) => { if (ev.key === 'Enter') { ev.preventDefault(); runPackageSearch(); } });
  const memAdd = $('#btn-mem-add');
  if (memAdd) memAdd.addEventListener('click', async () => {
    const text = ($('#mem-text') && $('#mem-text').value || '').trim();
    if (!text) { toast('Enter a memory note', true); return; }
    try {
      await api('/api/memory', {method: 'POST', body: {text, scope: ($('#mem-scope') && $('#mem-scope').value) || 'project', key: ($('#mem-key') && $('#mem-key').value) || ''}});
      if ($('#mem-text')) $('#mem-text').value = '';
      toast('Memory note saved');
      await loadExtensions();
    } catch (e) { toast(e.message, true); }
  });
  const memCompact = $('#btn-mem-compact');
  if (memCompact) memCompact.addEventListener('click', async () => {
    try {
      const res = await api('/api/memory/compact', {method: 'POST', body: {keep_per_scope: 200}});
      toast('Memory compacted: removed ' + (res.removed || 0));
      await loadExtensions();
    } catch (e) { toast(e.message, true); }
  });
  document.addEventListener('click', async (ev) => {
    const ap = ev.target.closest('[data-approval-id]');
    if (ap) {
      ev.preventDefault();
      const decision = ap.dataset.decision;
      try {
        await api('/api/approvals/decide', {method: 'POST', body: {id: ap.dataset.approvalId, decision}});
        toast('Approval ' + decision);
        if ($('#autonomy-assessment') && $('#autonomy-assessment').value) await loadAutonomy($('#autonomy-assessment').value);
      } catch (e) { toast(e.message, true); }
      return;
    }
    const tr = ev.target.closest('[data-traffic-id]');
    if (tr) { ev.preventDefault(); await showTrafficDetail(tr.dataset.trafficId); return; }
    const pi = ev.target.closest('[data-portable-install]');
    if (pi) { ev.preventDefault(); await portableAction('install', pi.dataset.portableInstall); return; }
    const pv = ev.target.closest('[data-portable-verify]');
    if (pv) { ev.preventDefault(); await portableAction('verify', pv.dataset.portableVerify); return; }
    const pr = ev.target.closest('[data-portable-remove]');
    if (pr) { ev.preventDefault(); await portableAction('remove', pr.dataset.portableRemove); return; }
    const rf = ev.target.closest('[data-retest-fid]');
    if (rf) {
      ev.preventDefault();
      const fid = rf.dataset.retestFid;
      if (!fid || !confirm('Replay the bound proof for finding ' + fid + ' and update its lifecycle?')) return;
      rf.disabled = true;
      try {
        const res = await api('/api/findings/' + encodeURIComponent(fid) + '/retest', {method: 'POST', body: {}});
        toast('Retest: ' + (res.retest_state || res.status || 'done'));
        if ($('#autonomy-assessment') && $('#autonomy-assessment').value) await loadAutonomy($('#autonomy-assessment').value);
      } catch (e) { toast(e.message, true); }
      finally { rf.disabled = false; }
      return;
    }
  });
}

async function doWebsearch() {
  const qEl = $('#websearch-q');
  const out = $('#websearch-results');
  const q = (qEl && qEl.value || '').trim();
  if (!q) { toast('Enter a search query', true); return; }
  out.innerHTML = '<div class="muted small">Searching…</div>';
  try {
    const data = await api('/api/websearch', {method: 'POST', body: {query: q}});
    const rows = data.results || [];
    out.innerHTML = rows.length ? `<div class="muted small" style="margin-bottom:4px">via ${esc(data.provider || 'auto')}</div>` + rows.map((r) => `
      <div class="web-result"><a href="${esc(r.url)}" target="_blank" rel="noopener">${esc(r.title || r.url)}</a>
        <div class="url">${esc(r.url)}</div>${r.snippet ? `<div class="snip">${esc(r.snippet.slice(0, 260))}</div>` : ''}</div>`).join('')
      : '<div class="muted small">No results.</div>';
  } catch (e) {
    out.innerHTML = `<div class="provider-err">${esc(e.message)}</div>`;
  }
}

async function doWebfetch() {
  const url = ($('#webfetch-url') && $('#webfetch-url').value || '').trim();
  const fmt = $('#webfetch-format') ? $('#webfetch-format').value : 'markdown';
  const out = $('#webfetch-out');
  if (!url) { toast('Enter a URL to fetch', true); return; }
  out.textContent = 'Fetching…';
  try {
    const d = await api('/api/webfetch', {method: 'POST', body: {url, format: fmt}});
    out.textContent = `HTTP ${d.status} — ${d.title || url}\n\n${d.error ? 'Error: ' + d.error : (d.text || '').slice(0, 14000)}`;
  } catch (e) {
    out.textContent = 'Error: ' + e.message;
    toast(e.message, true);
  }
}

async function doShell() {
  const input = $('#shell-cmd');
  const out = $('#shell-out');
  const cmd = (input && input.value || '').trim();
  if (!cmd) { toast('Enter a command to run', true); return; }
  out.textContent = 'Running…';
  try {
    const d = await api('/api/shell', {method: 'POST', body: {command: cmd}});
    out.textContent = `$ ${cmd}\n[exit ${d.exit_code} · ${d.duration_s}s]\n\n${d.output || '(no output)'}`;
  } catch (e) {
    out.textContent = `$ ${cmd}\n\nError: ${e.message}`;
    toast(e.message, true);
  }
}

/* ------------------------------ SOC / blue team ------------------------------ */
async function loadSoc() {
  try {
    const [overview, alerts, incidents, actions, rules, coverage, audit, kpis, campaigns,
           opsHealth, opsDecoys, opsAssets, opsWorkflows, opsIntegrations, opsIntel] = await Promise.all([
      api('/api/soc/overview'), api('/api/soc/alerts?limit=100'),
      api('/api/soc/incidents?limit=100'), api('/api/soc/actions?limit=100'),
      api('/api/soc/rules'), api('/api/soc/coverage'), api('/api/soc/audit?limit=60'),
      api('/api/soc/kpis'), api('/api/campaigns?limit=20'),
      api('/api/soc/ingest/health'), api('/api/soc/decoys'), api('/api/soc/assets'),
      api('/api/soc/workflows'), api('/api/soc/integrations'), api('/api/soc/intel?limit=50'),
    ]);
    S.soc = {overview, alerts: alerts.alerts || [], alertCounts: alerts.counts || {},
      incidents: incidents.incidents || [], actions: actions.actions || [],
      rules: rules.rules || [], coverage, audit, kpis: kpis || {},
      campaigns: campaigns.campaigns || [],
      ops: {health: opsHealth || {}, decoys: opsDecoys || {}, assets: opsAssets || {},
            workflows: opsWorkflows || {}, integrations: opsIntegrations || {},
            intel: opsIntel || {}}};
    renderSoc();
  } catch (e) { toast('Could not load SOC: ' + e.message, true); }
}

function renderSoc() {
  const d = S.soc;
  if (!d) return;
  const ov = d.overview || {};
  const nc = $('#nav-soc-count');
  if (nc) nc.textContent = (ov.alerts && ov.alerts.total) ? String(ov.alerts.total) : '';
  const cards = $('#soc-cards');
  if (cards) {
    const ev = ov.events || {};
    const cov = ov.coverage || {};
    cards.innerHTML = [
      ['Alerts', (ov.alerts || {}).total || 0],
      ['Open incidents', (ov.incidents || {}).total || 0],
      ['Events', ev.total || 0],
      ['Detection rules', ov.rules || 0],
      ['Purple tested', cov.tested_techniques || 0],
      ['Purple detected', cov.detected_techniques || 0],
    ].map(([k, v]) => `<div class="stat-card"><div class="stat-label">${esc(k)}</div><div class="stat-value">${esc(v)}</div></div>`).join('');
  }
  const kpiEl = $('#soc-kpis');
  if (kpiEl) {
    const k = d.kpis || {};
    const mttd = k.mttd || {};
    const mttr = k.mttr_by_tier || {};
    const fb = k.red_to_blue_feedback || {};
    const rt = k.rule_totals || {};
    const tierLine = Object.keys(mttr).map((t) => `${esc(t)}: mean=${esc(mttr[t].mean_s == null ? '-' : mttr[t].mean_s + 's')} verified=${esc(mttr[t].verified || 0)} rolled_back=${esc(mttr[t].rolled_back || 0)}`).join(' · ');
    kpiEl.innerHTML = `<div><b>KPIs</b> — MTTD mean=${esc(mttd.mean_s == null ? '-' : mttd.mean_s + 's')} (${esc(mttd.samples || 0)} sample(s)) · red→blue feedback=${esc(fb.feedback_rate == null ? '-' : fb.feedback_rate)} (${esc(fb.findings_with_later_alert || 0)}/${esc(fb.findings_total || 0)})</div>` +
      `<div class="muted">MTTR · ${tierLine || 'no response actions yet'}</div>` +
      `<div class="muted">Rules ${esc(rt.rules || 0)} · purple tests ${esc(rt.purple_tests || 0)} verified-detected ${esc(rt.purple_detected || 0)} · alert TP ${esc(rt.alerts_true_positive || 0)} / FP ${esc(rt.alerts_false_positive || 0)}</div>`;
  }
  const campEl = $('#soc-campaigns');
  if (campEl) {
    const camps = d.campaigns || [];
    campEl.innerHTML = camps.length ? camps.map((c) => {
      const plan = c.plan || {};
      const sps = (plan.subplans || []).map((s) => `<span class="muted">${esc(s.domain)}:${esc(s.runner || s.planner || '')}[${esc(s.status || 'pending')}]</span>`).join(' · ');
      return `<div style="border-bottom:1px solid var(--border);padding:4px 0"><code>${esc(c.id)}</code> <b>${esc(c.mode)}</b> [${esc(c.status)}] ${esc((c.objective || '').slice(0, 90))} <span class="muted">targets=${esc((c.targets || []).join(', ').slice(0, 80))}</span><br>${sps}${(plan.replan_changes || []).length ? ` <span class="muted">replans=${esc((plan.replan_changes || []).length)}</span>` : ''}
        <button class="btn btn-sm" data-camp-replan="${esc(c.id)}">Replan</button></div>`;
    }).join('') : '<div class="muted small">No campaigns yet — plan one above (red-only, blue-only or combined).</div>';
  }
  const cc = $('#soc-campaign-count');
  if (cc) cc.textContent = `(${(d.campaigns || []).length})`;
  const opsEl = $('#soc-ops');
  if (opsEl) {
    const o = d.ops || {};
    const h = o.health || {};
    const counts = (h.health || {}).counts || {};
    const lag = (h.lag || {}).overall || {};
    const dec = o.decoys || {};
    const decSum = dec.summary || {};
    const assets = o.assets || {};
    const assetSum = assets.summary || {};
    const wfs = o.workflows || {};
    const ints = o.integrations || {};
    const intSum = ints.summary || {};
    const iocs = (o.intel || {}).indicators || [];
    const wfList = (wfs.workflows || []).slice(0, 6).map((w) =>
      `<div><code>${esc(w.id)}</code> ${esc(w.name)} task=${esc(w.task)} enabled=${esc(w.enabled)} next=${esc(w.next_run || '-')} <button class="btn btn-sm" data-ops-action="run-workflow" data-wf="${esc(w.id)}">Run</button></div>`).join('');
    opsEl.innerHTML =
      `<div><b>Ingestion</b> — sources=${esc((h.health || {}).total || 0)} healthy=${esc(counts.healthy || 0)} stale=${esc(counts.stale || 0)} error=${esc(counts.error || 0)} retrying=${esc(counts.retrying || 0)} · lag=${esc(lag.level || 'unknown')}</div>` +
      `<div><b>Decoys</b> — total=${esc(decSum.total || 0)}</div>` +
      `<div><b>CMDB assets</b> — total=${esc(assetSum.total || 0)} critical=${esc(assetSum.critical_assets || 0)}</div>` +
      `<div><b>Integrations</b> — systems=${esc(intSum.total || 0)} enabled=${esc(intSum.enabled || 0)}</div>` +
      `<div><b>Threat intel</b> — indicators=${esc(iocs.length)}</div>` +
      `<div><b>Workflows</b>${wfList || ' <span class="muted">none</span>'}</div>`;
  }
  const ks = $('#soc-kill-state');
  if (ks) ks.textContent = ov.kill_switch ? 'KILL SWITCH ENGAGED (observe-only)' : 'kill switch off';
  const tel = $('#soc-telemetry');
  if (tel) {
    const t = ov.telemetry || {};
    const srcs = t.sources || [];
    tel.innerHTML = `<div class="muted">sources: ${srcs.length} · events: ${esc(t.events_total || 0)} · out-of-scope alerts: ${esc(t.out_of_scope_alerts || 0)}</div>` +
      srcs.slice(0, 8).map((s) => `<div><code>${esc(s.id)}</code> [${esc(s.health || 'ok')}] events=${esc(s.events_count || 0)} lag=${esc(s.lag_s == null ? '-' : s.lag_s)}s</div>`).join('');
  }
  const ab = $('#soc-alerts-body');
  if (ab) {
    ab.innerHTML = d.alerts.length ? d.alerts.map((a) => `<tr>
      <td><code>${esc(a.id)}</code><div class="muted small">${esc((a.title || '').slice(0, 90))}</div></td>
      <td>${esc(a.priority)}</td><td>${sevBadge(a.severity)}</td><td><code>${esc(a.mitre_technique || '-')}</code></td>
      <td>${esc(a.asset || '')}</td><td>${esc(Number(a.confidence || 0).toFixed(2))}</td><td>${esc(a.status || '')}</td>
      <td><button class="btn btn-sm" data-soc-action="defend" data-alert-id="${esc(a.id)}">Defend</button>
      ${a.incident_id ? `<button class="btn btn-sm" data-soc-action="show-incident" data-incident-id="${esc(a.incident_id)}">Incident</button>` : ''}</td></tr>`).join('')
      : '<tr><td colspan="8" class="muted small">No alerts yet — ingest telemetry above or run an assessment.</td></tr>';
  }
  const ac = $('#soc-alert-count');
  if (ac) ac.textContent = `(${d.alerts.length})`;
  const ib = $('#soc-incidents-body');
  if (ib) {
    ib.innerHTML = d.incidents.length ? d.incidents.map((i) => `<tr>
      <td><code>${esc(i.id)}</code></td><td>${esc(i.status || '')}</td><td>${sevBadge(i.severity)}</td>
      <td>${esc(i.asset || '')}</td><td>${esc((i.title || '').slice(0, 90))}</td>
      <td><button class="btn btn-sm" data-soc-action="show-incident" data-incident-id="${esc(i.id)}">Show</button>
      <button class="btn btn-sm" data-soc-action="incident" data-incident-id="${esc(i.id)}" data-op="triage">Triage</button>
      <button class="btn btn-sm" data-soc-action="incident" data-incident-id="${esc(i.id)}" data-op="investigate">Investigate</button>
      <button class="btn btn-sm" data-soc-action="incident" data-incident-id="${esc(i.id)}" data-op="contain">Contain</button>
      <button class="btn btn-sm" data-soc-action="incident" data-incident-id="${esc(i.id)}" data-op="close">Close</button></td></tr>`).join('')
      : '<tr><td colspan="6" class="muted small">No incidents yet.</td></tr>';
  }
  const ic = $('#soc-incident-count');
  if (ic) ic.textContent = `(${d.incidents.length})`;
  const actEl = $('#soc-actions');
  if (actEl) {
    actEl.innerHTML = d.actions.length ? d.actions.map((r) => `<div class="small" style="border-bottom:1px solid var(--border);padding:4px 0">
      <code>${esc(r.id)}</code> <b>${esc(r.action)}</b> on ${esc(r.target)} · tier <b>${esc(r.risk_class)}</b> · outcome <b>${esc(r.outcome)}</b> · verified=${esc(r.verified)} · approval=${esc(r.approval_id || '-')}
      ${r.outcome === 'awaiting_approval' && r.approval_id ? `<button class="btn btn-sm" data-soc-action="approve" data-approval-id="${esc(r.approval_id)}">Approve</button><button class="btn btn-sm" data-soc-action="deny" data-approval-id="${esc(r.approval_id)}">Deny</button>` : ''}
      ${['executed', 'verified'].includes(r.outcome) ? `<button class="btn btn-sm" data-soc-action="rollback" data-action-id="${esc(r.id)}">Rollback</button>` : ''}
      <div class="muted">${esc((r.reasoning || '').slice(0, 160))}${r.rollback_ref ? ' · rollback: ' + esc(r.rollback_ref) : ''}</div></div>`).join('')
      : '<div class="muted small">No response actions yet.</div>';
  }
  const actC = $('#soc-action-count');
  if (actC) actC.textContent = `(${d.actions.length})`;
  const rl = $('#soc-rules');
  if (rl) {
    rl.innerHTML = d.rules.map((r) => `<div class="small"><code>${esc(r.id)}</code> [${esc(r.severity || '')}] <code>${esc(r.technique || r.mitre_technique || '-')}</code> ${r.enabled ? 'on' : 'off'}${r.auto_generated ? ' auto' : ''} — ${esc(r.title || '')}
      <button class="btn btn-sm" data-soc-action="toggle-rule" data-rule-id="${esc(r.id)}" data-enabled="${r.enabled ? '0' : '1'}">${r.enabled ? 'Disable' : 'Enable'}</button></div>`).join('');
  }
  const rc = $('#soc-rule-count');
  if (rc) rc.textContent = `(${d.rules.length})`;
  const covEl = $('#soc-coverage');
  if (covEl) {
    const c = d.coverage || {};
    const rows = c.techniques || [];
    covEl.innerHTML = `<div class="muted small">${esc(JSON.stringify(c.summary || {}))}</div>` + rows.slice(0, 40).map((t) =>
      `<div class="small"><code>${esc(t.technique)}</code> ${esc(t.name)} · rule=${t.has_rule ? 'yes' : 'no'} · tests=${esc(t.tests)} · detected=${esc(t.detected)} · <b>${esc(t.gap)}</b></div>`).join('');
  }
  const aud = $('#soc-audit');
  if (aud) {
    const chain = (d.audit || {}).chain || {};
    const entries = (d.audit || {}).entries || [];
    aud.innerHTML = `<div class="muted">append-only chain: ${chain.ok ? 'VALID' : 'BROKEN'} (${esc(chain.entries || 0)} entries)</div>` +
      entries.slice(0, 25).map((e) => `<div><code>${esc(e.action)}</code> ${esc(e.target || '')} — ${esc((e.reasoning || '').slice(0, 100))} <span class="muted">${esc(e.actor || '')}</span></div>`).join('');
  }
}

async function loadSocIncident(id) {
  try {
    const inc = await api('/api/soc/incidents/' + encodeURIComponent(id));
    S.socIncident = inc;
    const el = $('#soc-incident-detail');
    if (!el) return;
    el.hidden = false;
    const comp = inc.compliance || {};
    const fw = comp.frameworks || {};
    el.innerHTML = `<h3>Incident ${esc(inc.id)} — ${esc(inc.status)}</h3>
      <div class="small">${esc(inc.summary || '')}${inc.root_cause ? '<br><b>Root cause:</b> ' + esc(inc.root_cause) : ''}</div>
      <div class="two-col" style="margin-top:8px">
        <div><h4>Attack timeline</h4>${(inc.timeline || []).map((t) => `<div class="small"><code>${esc(t.tier || '')}</code> ${esc(t.technique || '-')} ${esc(t.action || '')}${t.reversal ? ' <span class="muted">reversal: ' + esc(t.reversal) + '</span>' : ''}</div>`).join('') || '<div class="muted small">No timeline entries.</div>'}</div>
        <div><h4>Recommended plan</h4>${(inc.available_actions || []).map((p) => `<div class="small"><b>${esc(p.action)}</b> [${esc((p.risk || {}).level)}] — ${esc(p.why || '')}</div>`).join('') || '<div class="muted small">No plan.</div>'}
        <h4>Compliance mapping</h4>${Object.keys(fw).map((k) => `<div class="small"><b>${esc(k)}</b>: ${esc((fw[k] || []).join('; '))}</div>`).join('')}
        <div class="muted small">${esc(comp.disclaimer || '')}</div></div>
      </div>`;
  } catch (e) { toast(e.message, true); }
}

function bindSocUI() {
  const root = $('#view-soc');
  if (!root) return;
  root.addEventListener('click', async (ev) => {
    const replanBtn = ev.target.closest('[data-camp-replan]');
    if (replanBtn) {
      try {
        const res = await api('/api/campaigns/replan', {method: 'POST', body: {campaign_id: replanBtn.dataset.campReplan}});
        const ch = ((res.plan || {}).replan_changes || []).length;
        toast(`Campaign replanned (${ch} cumulative change(s))`);
        await loadSoc();
      } catch (e) { toast(e.message, true); }
      return;
    }
    const btn = ev.target.closest('[data-soc-action]');
    if (!btn) return;
    const act = btn.dataset.socAction;
    try {
      if (act === 'defend') {
        toast('Running defensive planner loop…');
        const res = await api('/api/soc/defend', {method: 'POST', body: {alert_id: btn.dataset.alertId, no_llm: true}});
        toast(res.ok ? `Defensive loop: ${res.summary}` : (res.message || res.error || 'failed'), !res.ok);
        await loadSoc();
      } else if (act === 'show-incident') {
        await loadSocIncident(btn.dataset.incidentId);
      } else if (act === 'incident') {
        const res = await api('/api/soc/incidents/' + encodeURIComponent(btn.dataset.incidentId) + '/transition', {method: 'POST', body: {action: btn.dataset.op}});
        toast(`Incident ${btn.dataset.op}: ${res.status || res.error || 'ok'}`, !!res.error);
        await loadSoc();
        await loadSocIncident(btn.dataset.incidentId);
      } else if (act === 'run-workflow') {
        const res = await api('/api/soc/workflows', {method: 'POST', body: {action: 'run', workflow_id: btn.dataset.wf}});
        toast(`Workflow: ${(res.run || {}).status || 'done'}`, ((res.run || {}).status !== 'success'));
        await loadSoc();
      } else if (act === 'approve' || act === 'deny') {
        const res = await api('/api/soc/response/approve', {method: 'POST', body: {approval_id: btn.dataset.approvalId, decision: act === 'approve' ? 'approved' : 'denied'}});
        toast(`Response ${act}: ${res.ok ? 'ok' : (res.error || 'done')}`);
        await loadSoc();
      } else if (act === 'rollback') {
        const res = await api('/api/soc/response/rollback', {method: 'POST', body: {action_id: btn.dataset.actionId}});
        toast(`Rollback: ${res.outcome || res.error}`, !res.ok);
        await loadSoc();
      } else if (act === 'toggle-rule') {
        await api('/api/soc/rules', {method: 'POST', body: {rule_id: btn.dataset.ruleId, enabled: btn.dataset.enabled === '1'}});
        await loadSoc();
      }
    } catch (e) { toast(e.message, true); }
  });
  const bind = (id, fn) => { const el = $(id); if (el) el.addEventListener('click', fn); };
  bind('#btn-refresh-soc', () => loadSoc());
  bind('#btn-ops-health', () => loadSoc());
  bind('#btn-ops-decoy-deploy', async () => {
    try {
      const r = await api('/api/soc/decoys', {method: 'POST', body: {action: 'deploy', n_files: 3}});
      toast(`Decoys deployed (total ${(r.summary || {}).total || 0})`); await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-ops-decoy-check', async () => {
    try {
      const r = await api('/api/soc/decoys', {method: 'POST', body: {action: 'check'}});
      toast(`Decoy touches: ${(r.check || {}).touches || 0}`); await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-ops-export', async () => {
    try {
      const r = await api('/api/soc/export', {method: 'POST', body: {format: 'sigma'}});
      toast(`Exported ${r.count || 0} Sigma rule(s)`);
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-ops-run-due', async () => {
    try {
      const r = await api('/api/soc/workflows', {method: 'POST', body: {action: 'run_due'}});
      const ran = (r.run_due || {}).ran || [];
      toast(`Workflows run: ${ran.length}`); await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-soc-policy', async () => {
    try {
      await api('/api/soc/policy', {method: 'POST', body: {level: $('#soc-policy-level').value, confidence_threshold: Number($('#soc-policy-threshold').value || 0.8)}});
      toast('Autonomy policy updated'); await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-soc-kill-engage', async () => {
    try { await api('/api/soc/killswitch', {method: 'POST', body: {engaged: true}}); toast('Kill switch engaged'); await loadSoc(); }
    catch (e) { toast(e.message, true); }
  });
  bind('#btn-soc-kill-release', async () => {
    try { await api('/api/soc/killswitch', {method: 'POST', body: {engaged: false}}); toast('Kill switch released'); await loadSoc(); }
    catch (e) { toast(e.message, true); }
  });
  bind('#btn-soc-ingest', async () => {
    try {
      const res = await api('/api/soc/ingest', {method: 'POST', body: {
        kind: $('#soc-ingest-kind').value, source: $('#soc-ingest-source').value,
        host: $('#soc-ingest-host').value, text: $('#soc-ingest-text').value}});
      const out = $('#soc-ingest-result');
      if (out) out.textContent = `${res.events} event(s), in-scope ${res.in_scope}, out-of-scope ${(res.out_of_scope || []).length}, alerts ${(res.alerts || []).length}, incidents ${(res.incidents || []).length}`;
      await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-soc-rule-add', async () => {
    try {
      const res = await api('/api/soc/rules', {method: 'POST', body: {text: $('#soc-rule-text').value}});
      const out = $('#soc-rule-result'); if (out) out.textContent = `added ${res.rule_id} (${res.technique || 'unmapped'})`;
      await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-soc-rule-test', async () => {
    try {
      const res = await api('/api/soc/rules', {method: 'POST', body: {action: 'test', text: $('#soc-rule-text').value}});
      const out = $('#soc-rule-result'); if (out) out.textContent = `matched ${res.matched} event(s)`;
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-soc-simulate', async () => {
    try {
      const res = await api('/api/soc/purple/simulate', {method: 'POST', body: {technique: $('#soc-sim-technique').value, asset: $('#soc-sim-asset').value}});
      const out = $('#soc-sim-result');
      if (out) out.textContent = res.out_of_scope ? (res.message || 'out of scope') : `detected=${res.detected} observed=${res.observed} alerts=${(res.alert_ids || []).join(',')}`;
      await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  const campBody = () => ({
    objective: $('#camp-objective').value,
    targets: $('#camp-targets').value,
    alert_id: $('#camp-alert-id').value,
    incident_id: $('#camp-incident-id').value,
    no_llm: true,
  });
  bind('#btn-camp-plan', async () => {
    try {
      const res = await api('/api/campaigns/plan', {method: 'POST', body: campBody()});
      const out = $('#camp-result');
      if (out) out.textContent = `campaign ${res.campaign_id} mode=${res.mode} source=${res.source} subplans=${(res.subplans || []).length}`;
      toast(`Campaign planned: ${res.mode} (${(res.subplans || []).length} sub-plan(s))`);
      await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
  bind('#btn-camp-run', async () => {
    try {
      toast('Running unified campaign…');
      const res = await api('/api/campaigns/run', {method: 'POST', body: campBody()});
      const out = $('#camp-result');
      if (out) out.textContent = res.summary || `mode=${res.mode} ok=${res.ok}`;
      toast(res.ok ? `Campaign ${res.campaign_id}: ${res.stop_reason}` : (res.message || 'failed'), !res.ok);
      await loadSoc();
    } catch (e) { toast(e.message, true); }
  });
}

/* ------------------------------ init ------------------------------ */
async function loadState() {
  const st = await api('/api/state' + (S.sessionId ? '?session_id=' + encodeURIComponent(S.sessionId) : ''));
  S.state = st;
  S.models = st.models;
  S.sessions = st.sessions || [];
  S.assessments = st.assessments || [];
  renderSidebar();
  renderSelectors();
  renderConvList();
  renderBadges();
  return st;
}

async function init() {
  const savedTheme = localStorage.getItem('ak-theme-v2') || 'dark';
  document.documentElement.dataset.theme = savedTheme === 'light' ? 'light' : 'dark';
  bindGlobalUI();
  bindActivityToggles();
  bindProfileUI();
  bindProviderUI();
  bindSocUI();
  try {
    await loadState();
  } catch (e) {
    toast(e.message, true);
  }
  const hash = (location.hash || '').replace('#', '');
  const initial = VIEWS.includes(hash) ? hash : 'chat';
  if (initial === 'chat') {
    const latest = (S.sessions || []).find((s) => s.messages > 0) || (S.sessions || [])[0];
    if (latest) await openSession(latest.id, true);
    else newConversation();
  }
  setView(initial, true);
  if (initial === 'chat') {
    const ta = $('#chat-input');
    if (ta) ta.focus();
  }
}

if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
else init();
