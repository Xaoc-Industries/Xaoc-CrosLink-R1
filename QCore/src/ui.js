import { h, Fragment } from 'preact';
import { useState, useEffect, useRef } from 'preact/hooks';
import htm from 'htm';
import { invoke } from './backend.js';
import { state, useStore, set, go, toast, dismissToast, askConfirm, askText, openModal, closeModal, logAct, reloadBoards, runAck, sendCommand, refreshStatus, pushWork, ackText } from './store.js';
import { health, snapOf, daemonKey, isUsable, ipv4Choices, deriveLinks, serverInstances, attention, newWork, addLink, addServer, removeLink, checkWork, nextServerId, hasSeqInfo, isStale, trimUnusedServers } from './model.js';
import { fmtBytes, fmtRate, fmtDuration, ago, short, shortKey, fmtKb, copyText, randomHex, isPairingKey, parseSubnets, clone, removalNotice } from './util.js';

const html = htm.bind(h);

const P = { plus: 'M12 5v14M5 12h14', refresh: 'M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7', gear: 'M12 15a3 3 0 1 0 0-6 3 3 0 0 0 0 6zM19 12l2-1-2-4-2 1-2-1V5h-4v2l-2 1-2-1-2 4 2 1v2l-2 1 2 4 2-1 2 1v2h4v-2l2-1 2 1 2-4-2-1z', copy: 'M9 9h10v10H9zM5 15V5h10', trash: 'M4 7h16M9 7V4h6v3M6 7l1 13h10l1-13', link: 'M10 14a4 4 0 0 0 5.7 0l3-3a4 4 0 0 0-5.7-5.7l-1 1M14 10a4 4 0 0 0-5.7 0l-3 3a4 4 0 0 0 5.7 5.7l1-1', grid: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z', more: 'M5 12h.01M12 12h.01M19 12h.01', alert: 'M12 4l9 16H3zM12 10v4M12 17h.01', check: 'M5 12l5 5 9-10', key: 'M14 10a4 4 0 1 0-3.5 4L21 14v3h-3v3h-3v-3', down: 'M12 4v14M6 12l6 6 6-6', up: 'M12 20V6M6 12l6-6 6 6', x: 'M6 6l12 12M18 6L6 18', power: 'M12 3v9M6.5 6.5a8 8 0 1 0 11 0', server: 'M4 5h16v6H4zM4 13h16v6H4zM8 8h.01M8 16h.01', laptop: 'M5 6h14v10H5zM3 19h18', download: 'M12 4v11M7 11l5 5 5-5M5 20h14', upload: 'M12 16V5M7 9l5-5 5 5M5 20h14', shield: 'M12 3l8 3v6c0 5-3.5 8-8 9-4.5-1-8-4-8-9V6z' };
const Icon = ({ n, s = 16 }) => html`<svg class="ico" width=${s} height=${s} viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d=${P[n]} /></svg>`;
const Dot = ({ level }) => html`<span class=${`dot ${level}`}></span>`;
const Pill = ({ level, children }) => html`<span class=${`pill ${level}`}><${Dot} level=${level} />${children}</span>`;
const Btn = ({ kind = '', busy, icon, children, ...r }) => html`<button class=${`btn ${kind} ${busy ? 'busy' : ''}`} disabled=${busy || r.disabled} ...${r}>${icon && !busy ? html`<${Icon} n=${icon} s=${14} />` : ''}${busy ? html`<span class="spin"></span>` : ''}${children}</button>`;
const Card = ({ title, sub, actions, children, cls = '' }) => html`<section class=${`card ${cls}`}>${title ? html`<header><div><h3>${title}</h3>${sub ? html`<p>${sub}</p>` : ''}</div><div class="row">${actions}</div></header>` : ''}${children}</section>`;
const KV = ({ k, children, mono }) => html`<div class="kv"><span>${k}</span><b class=${mono ? 'mono' : ''}>${children}</b></div>`;
const Field = ({ label, hint, children }) => html`<label class="field"><span>${label}</span>${children}${hint ? html`<small>${hint}</small>` : ''}</label>`;
const Empty = ({ icon, title, children }) => html`<div class="empty"><${Icon} n=${icon} s=${28} /><h3>${title}</h3><p>${children}</p></div>`;
const Copy = ({ text, label = 'Copy' }) => html`<button type="button" class="btn sm" onClick=${async () => { const ok = await copyText(text); toast(ok ? 'ok' : 'error', ok ? 'Copied' : 'Copy failed'); }}><${Icon} n="copy" s=${13} />${label}</button>`;

function Menu({ items }) {
  const [open, setOpen] = useState(false), ref = useRef();
  useEffect(() => { const f = e => { if (!ref.current?.contains(e.target)) setOpen(false); }; document.addEventListener('mousedown', f); return () => document.removeEventListener('mousedown', f); }, []);
  return html`<div class="menu" ref=${ref}><button class="btn icon" aria-label="More" onClick=${() => setOpen(!open)}><${Icon} n="more" /></button>
    ${open && html`<div class="pop">${items.map(i => i.sep ? html`<hr />` : html`<button class=${i.danger ? 'danger' : ''} onClick=${() => { setOpen(false); i.run(); }}>${i.label}</button>`)}</div>`}</div>`;
}

function Modal({ title, sub, onClose, children, foot, wide }) {
  useEffect(() => { const f = e => e.key === 'Escape' && onClose(); window.addEventListener('keydown', f); return () => window.removeEventListener('keydown', f); }, [onClose]);
  return html`<div class="backdrop" onMouseDown=${e => e.target === e.currentTarget && onClose()}><div class=${`modal ${wide ? 'wide' : ''}`} role="dialog"><header><div><h2>${title}</h2>${sub ? html`<p>${sub}</p>` : ''}</div><button class="btn icon ghost" onClick=${onClose} aria-label="Close"><${Icon} n="x" /></button></header><div class="body">${children}</div>${foot ? html`<footer>${foot}</footer>` : ''}</div></div>`;
}

function ConfirmDialog({ m }) {
  const [checked, setChecked] = useState(!!m.checkbox?.default);
  return html`<${Modal} title=${m.title} onClose=${() => closeModal(null)} foot=${html`<${Btn} onClick=${() => closeModal(null)}>Cancel</${Btn}><${Btn} kind=${m.danger ? 'danger' : 'primary'} autofocus onClick=${() => closeModal({ checked })}>${m.confirm || 'OK'}</${Btn}>`}>
    <p class="plain">${m.body}</p>${m.checkbox && html`<label class="check"><input type="checkbox" checked=${checked} onChange=${e => setChecked(e.target.checked)} /><span>${m.checkbox.label}</span></label>`}</${Modal}>`;
}
function TextDialog({ m }) {
  const [v, setV] = useState(m.value || '');
  const done = () => v.trim() && closeModal(v.trim());
  return html`<${Modal} title=${m.title} onClose=${() => closeModal(null)} foot=${html`<${Btn} onClick=${() => closeModal(null)}>Cancel</${Btn}><${Btn} kind="primary" onClick=${done}>${m.confirm || 'Save'}</${Btn}>`}>
    <${Field} label=${m.label}><input autofocus value=${v} onInput=${e => setV(e.target.value)} onKeyDown=${e => e.key === 'Enter' && done()} /></${Field}></${Modal}>`;
}

const Toasts = () => html`<div class="toasts">${state.toasts.map(t => html`<div class=${`toast ${t.kind}`}><${Icon} n=${t.kind === 'error' ? 'alert' : 'check'} s=${16} /><span>${t.text}</span>${t.action ? html`<button class="btn sm" onClick=${() => { t.action.run(); dismissToast(t.id); }}>${t.action.label}</button>` : ''}<button class="x" onClick=${() => dismissToast(t.id)}>×</button></div>`)}</div>`;

function KeyScreen() {
  const [key, setKey] = useState(''), [base, setBase] = useState(state.apiBase || ''), [busy, setBusy] = useState(false), [err, setErr] = useState('');
  const submit = async e => {
    e.preventDefault(); setBusy(true); setErr('');
    try { const apiBase = await invoke('save_api_base', { apiBase: base }); set({ apiBase }); setBase(apiBase); await invoke('save_api_key', { apiKey: key }); set({ hasApiKey: true }); if (!state.boards.length) openModal('add'); } catch (x) { setErr(String(x)); } finally { setBusy(false); }
  };
  return html`<div class="welcome"><form class="wcard" onSubmit=${submit}><div class="logo big"><i></i><i></i><i></i></div><h1>Welcome to QCore</h1><p>Control your QNyx post-quantum mesh from one place. Start by entering your control plane's address and API key; they are stored on this system only.</p>
    ${err && html`<div class="banner error">${err}</div>`}<${Field} label="QCtrl address" hint="Host and port of your control plane, e.g. xaocindustries.com:8080. QCore connects over post-quantum TLS and accepts only a certificate from the pinned QCtrl CA."><input class="mono" placeholder="xaocindustries.com:8080" value=${base} onInput=${e => setBase(e.target.value)} autocomplete="off" spellcheck="false" /></${Field}>
    <${Field} label="API key"><input type="password" autofocus placeholder="Paste your API key" value=${key} onInput=${e => setKey(e.target.value)} autocomplete="off" /></${Field}>
    <${Btn} kind="primary" busy=${busy} disabled=${!key.trim() || !base.trim()}>Continue</${Btn}></form></div>`;
}

function Sidebar() {
  const { boards, snaps, route, now } = state, att = attention(boards, snaps, now).filter(a => a.level !== 'info').length;
  return html`<aside class="side"><div class="brand"><div class="logo"><i></i><i></i><i></i></div><b>QCore</b></div>
    <nav><button class=${`nav ${route.page === 'fleet' ? 'on' : ''}`} onClick=${() => go('fleet')}><${Icon} n="grid" />Fleet${att ? html`<em class="badge">${att}</em>` : ''}</button>
    <div class="nav-h"><span>Devices</span><button class="btn icon ghost" title="Add device (⌘N)" onClick=${() => openModal('add')}><${Icon} n="plus" s=${14} /></button></div>
    ${boards.map(b => { const s = snapOf(snaps, b.id), hl = health(s, now); return html`<button class=${`nav dev ${route.page === 'device' && route.id === b.id ? 'on' : ''}`} onClick=${() => go('device', b.id)}><${Dot} level=${hl.level} /><span class="nm">${b.id}</span><small>${hl.level === 'ok' ? (s.daemon?.host?.hostname || '') : hl.label}</small></button>`; })}
    ${!boards.length && html`<p class="muted pad">No devices yet.</p>`}</nav>
    <div class="side-foot"><button class="nav" onClick=${() => openModal('settings')}><${Icon} n="gear" />Settings</button><div class="fp" title=${state.fingerprint}>Controller ${short(state.fingerprint, 12)} · v${state.version}</div></div></aside>`;
}

const stateLabel = { up: ['ok', 'Connected'], down: ['error', 'Failing'], connecting: ['idle', 'Connecting'], idle: ['idle', 'Not running'], unknown: ['idle', 'Unknown'], disabled: ['idle', 'Disabled'] };

async function disconnect(link) {
  const r = await askConfirm({ title: `Disconnect ${link.client}?`, body: `${link.client} will stop connecting to ${link.server || link.target}. QCore sends the changed configuration to the device(s) involved.`, confirm: 'Disconnect', danger: true, checkbox: link.server ? { label: `Also revoke ${link.client}'s key on ${link.server}`, default: true } : null });
  if (!r) return;
  set({ busy: { ...state.busy, [link.key]: true } });
  try {
    const work = newWork(state.boards); removeLink(work, state.boards, state.snaps, link, !!r.checked);
    const res = await pushWork(work); toast(res.warnings.length ? 'error' : 'ok', res.warnings.length ? res.warnings.join('; ') : 'Disconnected');
  } catch (e) { toast('error', `Disconnect failed: ${e.message || e}`); } finally { const b = { ...state.busy }; delete b[link.key]; set({ busy: b }); }
}
const rekey = l => sendCommand(l.client, `Rekey ${l.target}`, { op: 'rekey', peer: l.cfg.peer, key_port: Number(l.cfg.key_port) }, { key: `${l.key}:rekey` });
const restartLink = l => sendCommand(l.client, `Restart ${l.target}`, { op: 'restart_client', peer: l.cfg.peer, key_port: Number(l.cfg.key_port) }, { key: `${l.key}:restart` });

const Rates = ({ rx, tx }) => html`<span class="rates"><span><${Icon} n="down" s=${12} />${fmtRate(rx)}</span><span><${Icon} n="up" s=${12} />${fmtRate(tx)}</span></span>`;

function LinkRow({ l, showClient = true }) {
  const [lv, lb] = stateLabel[l.state];
  return html`<tr><td>${showClient ? html`<a class="lnk" onClick=${() => go('device', l.client)}>${l.client}</a>` : ''}<div class="sub">${l.cfg.cover ? 'obfuscated · ' : ''}${l.cfg.full_tunnel ? 'full tunnel · ' : ''}${l.status?.tunnel_ip || ''}</div></td>
    <td>${l.server ? html`<a class="lnk" onClick=${() => go('device', l.server)}>${l.server}</a>` : html`<span class="muted">external</span>`}<div class="sub mono">${l.target}</div></td>
    <td><${Pill} level=${lv}>${lb}</${Pill}>${l.error && l.state !== 'up' ? html`<div class="sub err">${l.error}</div>` : ''}</td>
    <td><${Rates} rx=${l.rxBps} tx=${l.txBps} /></td>
    <td class="acts"><${Btn} kind="sm" busy=${state.busy[`${l.key}:rekey`]} disabled=${l.state === 'unknown'} onClick=${() => rekey(l)}>Rekey</${Btn}><${Btn} kind="sm" busy=${state.busy[`${l.key}:restart`]} disabled=${l.state === 'unknown'} onClick=${() => restartLink(l)}>Restart</${Btn}><${Btn} kind="sm danger" busy=${state.busy[l.key]} onClick=${() => disconnect(l)}>Disconnect</${Btn}></td></tr>`;
}
const LinksTable = ({ links }) => html`<div class="tw"><table><thead><tr><th>Client</th><th>Server</th><th>Status</th><th>Traffic</th><th></th></tr></thead><tbody>${links.map(l => html`<${LinkRow} key=${l.key} l=${l} />`)}</tbody></table></div>`;

function Topology({ boards, snaps, links, now }) {
  const W = 640, H = 300, cx = W / 2, cy = H / 2 - 8, R = Math.min(92, 36 + boards.length * 14), pos = {};
  boards.forEach((b, i) => { const a = (i / boards.length) * Math.PI * 2 - Math.PI / 2; pos[b.id] = boards.length === 1 ? [cx, cy] : [cx + Math.cos(a) * R * 1.6, cy + Math.sin(a) * R]; });
  const col = { up: 'var(--ok)', down: 'var(--err)', connecting: 'var(--warn)', idle: 'var(--mute)', unknown: 'var(--mute)', disabled: 'var(--mute)' };
  return html`<svg class="topo" viewBox=${`0 0 ${W} ${H}`} role="img" aria-label="Network topology"><defs><marker id="ah" viewBox="0 0 8 8" refX="7" refY="4" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0L8 4L0 8z" fill="context-stroke" /></marker></defs>
    ${links.filter(l => l.server && pos[l.client] && pos[l.server]).map(l => { const [x1, y1] = pos[l.client], [x2, y2] = pos[l.server], dx = x2 - x1, dy = y2 - y1, d = Math.hypot(dx, dy) || 1, k = 26 / d; return html`<line x1=${x1 + dx * k} y1=${y1 + dy * k} x2=${x2 - dx * k} y2=${y2 - dy * k} stroke=${col[l.state]} stroke-width="2.2" stroke-dasharray=${l.state === 'up' ? '' : '5 4'} marker-end="url(#ah)" />`; })}
    ${boards.map(b => { const [x, y] = pos[b.id], hl = health(snapOf(snaps, b.id), now), serving = (b.server_configs || []).length; return html`<g class="node" transform=${`translate(${x},${y})`} onClick=${() => go('device', b.id)}><circle r="22" class=${`n ${hl.level}`} /><text y="4" text-anchor="middle" class="nt">${serving ? 'S' : 'C'}</text><text y="40" text-anchor="middle" class="nl">${b.id.length > 16 ? b.id.slice(0, 15) + '…' : b.id}</text></g>`; })}</svg>`;
}

function FleetPage() {
  const { boards, snaps, now, activity } = state, links = deriveLinks(boards, snaps, now), att = attention(boards, snaps, now);
  const online = boards.filter(b => health(snapOf(snaps, b.id), now).level === 'ok').length, up = links.filter(l => l.state === 'up').length;
  const rx = links.reduce((a, l) => a + (l.rxBps || 0), 0), tx = links.reduce((a, l) => a + (l.txBps || 0), 0);
  if (state.qctrlCaError && !boards.length) return html`<div class="page"><div class="banner error"><b>No control plane CA.</b> ${state.qctrlCaError}</div></div>`;
  if (!boards.length) return html`<div class="page"><${Empty} icon="laptop" title="Pair your first device">Each device runs the QNyx daemon. Generate a pairing key here, give it to the daemon, and it will appear within seconds.<div class="mt"><${Btn} kind="primary" icon="plus" onClick=${() => openModal('add')}>Add device</${Btn}></div></${Empty}></div>`;
  return html`<div class="page"><header class="ph"><div><h1>Fleet</h1><p>${boards.length} device${boards.length === 1 ? '' : 's'} · ${links.length} link${links.length === 1 ? '' : 's'}</p></div><div class="row"><${Btn} icon="plus" onClick=${() => openModal('add')}>Add device</${Btn}><${Btn} kind="primary" icon="link" onClick=${() => openModal('connect', {})} disabled=${boards.length < 2}>Connect devices</${Btn}></div></header>
    <div class="stats"><div class="stat"><span>Devices online</span><b>${online}<small> / ${boards.length}</small></b></div><div class="stat"><span>Links up</span><b>${up}<small> / ${links.length}</small></b></div><div class=${`stat ${att.some(a => a.level !== 'info') ? 'bad' : ''}`}><span>Needs attention</span><b>${att.filter(a => a.level !== 'info').length}</b></div><div class="stat"><span>Throughput</span><b class="sm"><${Icon} n="down" s=${14} />${fmtRate(rx)} <${Icon} n="up" s=${14} />${fmtRate(tx)}</b></div></div>
    ${att.length > 0 && html`<${Card} title="Needs attention" cls="att">${att.map(a => html`<div class=${`att-row ${a.level}`} key=${a.id}><${Icon} n=${a.level === 'info' ? 'refresh' : 'alert'} /><div><b>${a.title}</b><p>${a.detail}</p></div><div class="row">${a.action === 'client' && html`<${Btn} kind="sm" onClick=${() => sendCommand(a.board, `Restart ${a.peer}:${a.keyPort}`, { op: 'restart_client', peer: a.peer, key_port: a.keyPort })}>Restart</${Btn}><${Btn} kind="sm" onClick=${() => sendCommand(a.board, `Rekey ${a.peer}:${a.keyPort}`, { op: 'rekey', peer: a.peer, key_port: a.keyPort })}>Rekey</${Btn}>`}${a.action === 'refresh' && html`<${Btn} kind="sm" onClick=${() => refreshStatus(a.board)}>Refresh</${Btn}>`}${a.action === 'pairing' && html`<${Btn} kind="sm" onClick=${() => openModal('add', { pair: a.board })}>Show instructions</${Btn}>`}<${Btn} kind="sm ghost" onClick=${() => go('device', a.board)}>Open</${Btn}></div></div>`)}</${Card}>`}
    <${Card} title="Topology" sub="Arrows point from client to server. Click a device to open it."><${Topology} boards=${boards} snaps=${snaps} links=${links} now=${now} /></${Card}>
    <${Card} title="Links">${links.length ? html`<${LinksTable} links=${links} />` : html`<${Empty} icon="link" title="No links yet">Connect two devices: one acts as the server, the other dials it.</${Empty}>`}</${Card}>
    <${Card} title="Recent activity">${activity.length ? html`<div class="feed">${activity.slice(-12).reverse().map(a => html`<div class=${`f ${a.level}`}><time>${new Date(a.at_ms).toLocaleTimeString()}</time><b>${a.board}</b><span>${a.message}</span></div>`)}</div>` : html`<p class="muted pad">Nothing yet.</p>`}</${Card}></div>`;
}

function PairingSteps({ board }) {
  const code = board.access_code;
  if (board.enroll_secret) return html`<ol class="steps"><li>Copy the installer QCore saved for <b>${board.id}</b> to the device, e.g. <code>scp qnyx-install-… device:</code>.</li>
    <li>On the device run <code>chmod +x qnyx-install-…</code> and <code>sudo ./qnyx-install-…</code>. It installs QNyx, pins it to this controller and starts it. The remote shell stays off; add <code>--exec</code> only if QCore should be able to run shell commands as root on this device.</li>
    <li>This page updates by itself when the agent joins and proves it came from this installer. Lost the file? Remove the device and generate a new installer.</li></ol>`;
  return html`<ol class="steps"><li>Save this pairing key on the device, e.g. in <code>/etc/qnyx/access-code</code> (permissions 600).<div class="code"><code>${code}</code><${Copy} text=${code} /></div></li>
    <li>Point the daemon at it: <code>access_code_file = "/etc/qnyx/access-code"</code> in <code>/etc/qnyx/qnyx.conf</code> (or set <code>QNYX_ACCESS_CODE</code>), and add your API key there as <code>api_key</code>. Set <code>controller_pubkey</code> to this controller's public key (Settings) so the agent cannot be paired with anyone else.</li><li>Start or restart the QNyx daemon. This page updates by itself when it joins. This path trusts the first agent that joins: compare its fingerprint with the one in the agent's log.</li></ol>`;
}

function ShellCard({ board, ready }) {
  const [cmd, setCmd] = useState(''), [out, setOut] = useState(''), busyKey = `${board.id}:exec`;
  const run = async e => {
    e.preventDefault();
    const c = cmd.trim();
    if (!c) return;
    const ack = await sendCommand(board.id, `Shell: ${c}`, { op: 'exec', cmd: c }, { key: busyKey, quiet: true });
    if (ack) setOut(ack.errors?.length ? ack.errors.join('\n') : (ack.changes || []).join('\n') || 'No output');
  };
  return html`<${Card} title="Remote shell" sub="Runs one command on the device (/bin/sh -c; up to ~20s) and shows the result.">
    <form class="row pad" onSubmit=${run}><input
  class="mono"
  type="text"
  autocapitalize="off"
  autocorrect="off"
  spellcheck="false"
  autocomplete="off"
  placeholder="e.g. uptime"
  value=${cmd}
  onInput=${e => setCmd(e.target.value)}
  disabled=${!ready}
/>
    <${Btn} kind="primary" busy=${state.busy[busyKey]} disabled=${!ready || !cmd.trim()}>Run</${Btn}></form>
    ${out ? html`<pre class="log">${out}</pre>` : ''}
  </${Card}>`;
}

function Overview({ board, snap }) {
  const { boards, snaps, now } = state, d = snap?.daemon || {}, host = d.host || {}, ready = snap?.state === 'ready';
  const links = deriveLinks(boards, snaps, now).filter(l => l.client === board.id), inst = serverInstances(board, snap, boards, snaps);
  const memUsed = host.mem_total_kb ? 1 - host.mem_available_kb / host.mem_total_kb : null;
  return html`<div class="cols"><div class="col">
    <${Card} title="Connects to" sub="Servers this device dials" actions=${html`<${Btn} kind="sm" icon="plus" onClick=${() => openModal('connect', { client: board.id })} disabled=${boards.length < 2}>Connect to a server</${Btn}>`}>${links.length ? html`<${LinksTable} links=${links} />` : html`<p class="muted pad">Not connected to any server.</p>`}</${Card}>
    <${Card} title="Serves" sub="Clients that dial this device" actions=${html`<${Btn} kind="sm" icon="plus" onClick=${() => openModal('connect', { server: board.id })} disabled=${boards.length < 2}>Add clients</${Btn}>`}>
      ${inst.length ? inst.map(i => html`<div class="inst" key=${i.cfg.server_id}><div class="inst-h"><b>Server ${i.cfg.server_id}</b><span class="mono muted">port ${i.cfg.key_port}</span><${Pill} level=${i.status?.phase === 'listening' ? 'ok' : 'idle'}>${i.status?.phase || (ready ? 'not running' : 'unknown')}</${Pill}><span class="sp"></span>
        <${Btn} kind="sm" busy=${state.busy[`${board.id}:srv${i.cfg.server_id}`]} onClick=${() => sendCommand(board.id, `Restart server ${i.cfg.server_id}`, { op: 'restart_server', server_id: i.cfg.server_id }, { key: `${board.id}:srv${i.cfg.server_id}` })}>Restart</${Btn}></div>
        ${i.approved.length ? html`<div class="tw"><table><thead><tr><th>Approved client</th><th>Session</th><th>Traffic</th><th></th></tr></thead><tbody>${i.approved.map(a => { const fp = snapOf(snaps, a.device)?.daemon_fingerprint, s = i.sessions.find(x => x.identity_sha256 && x.identity_sha256 === fp); return html`<tr><td>${a.device ? html`<a class="lnk" onClick=${() => go('device', a.device)}>${a.device}</a>` : html`<span class="mono muted">${shortKey(a.key)}</span>`}</td><td>${s ? html`<${Pill} level="ok">Connected</${Pill}><div class="sub mono">${s.tunnel_ip} · ${s.iface} · ${fmtDuration(s.uptime_secs)}</div>` : html`<${Pill} level="idle">Not connected</${Pill}>`}</td><td>${s ? html`<${Rates} rx=${s.traffic?.rx_bps} tx=${s.traffic?.tx_bps} />` : ''}</td><td class="acts">${s && html`<${Btn} kind="sm danger" busy=${state.busy[`${board.id}:kick${s.net_id}`]} onClick=${async () => { if (await askConfirm({ title: 'Disconnect this session?', body: `${a.device || 'The client'} is disconnected now and will reconnect on its own unless you revoke it.`, confirm: 'Disconnect' })) sendCommand(board.id, `Kick session ${s.net_id}`, { op: 'kick', server_id: i.cfg.server_id, net_id: s.net_id }, { key: `${board.id}:kick${s.net_id}` }); }}>Kick</${Btn}>`}</td></tr>`; })}</tbody></table></div>` : html`<p class="muted pad">No approved clients yet.</p>`}</div>`) : html`<p class="muted pad">This device is not acting as a server.</p>`}</${Card}><${ShellCard} board=${board} ready=${ready} /></div>
    <div class="col">
    <${Card} title="Device">${ready ? html`<${KV} k="Hostname">${host.hostname || '–'}</${KV}><${KV} k="System">${host.os || '–'}</${KV}><${KV} k="Kernel">${host.kernel || '–'} · ${host.arch || ''} · ${host.cpus || '?'} cores</${KV}><${KV} k="Load">${(host.load || []).map(x => x.toFixed(2)).join('  ') || '–'}</${KV}><${KV} k="Memory">${memUsed == null ? '–' : html`<span class="bar"><i style=${`width:${Math.round(memUsed * 100)}%`}></i></span> ${fmtKb(host.mem_total_kb * memUsed)} / ${fmtKb(host.mem_total_kb)}`}</${KV}><${KV} k="Daemon">v${d.version || '?'} · up ${fmtDuration(d.uptime_secs)}${host.root === false ? ' · not root' : ''}</${KV}>` : html`<p class="muted pad">Available once the daemon reports.</p>`}</${Card}>
    <${Card} title="Controller link" sub="How this controller and the daemon stay in step">${ready ? html`<${KV} k="Pinned to">${snap.pin === 'mine' ? html`<${Pill} level="ok">This controller</${Pill}>` : snap.pin === 'foreign' ? html`<${Pill} level="error">Another controller</${Pill}>` : html`<${Pill} level="idle">${snap.pin}</${Pill}>`}</${KV}>
      ${hasSeqInfo(snap) ? html`<${KV} k="Last accepted seq" mono>${snap.sequence}</${KV}><${KV} k="Next expected seq" mono>${snap.next_seq ?? '–'}</${KV}>` : html`<${KV} k="Sequence">${snap.next_seq ?? '–'} <small class="muted">(older daemon: update it for exact values)</small></${KV}>`}
      <${KV} k="Configuration">${snap.in_sync === true ? html`<${Pill} level="ok">In sync</${Pill}>` : snap.in_sync === false ? html`<${Pill} level="warn">Reading…</${Pill}>` : '–'} <span class="mono muted">${short(snap.config_sha256, 8)}</span></${KV}>
      <${KV} k="Channel">${d.board ? `${d.board.initiator ? 'daemon initiated' : 'controller initiated'} · key ${fmtDuration(d.board.handshake_age_secs)} old` : '–'}</${KV}><${KV} k="Last report">${ago(snap.last_update_ms, now)}</${KV}>` : html`<p class="muted pad">Not connected.</p>`}</${Card}>
    <${Card} title="Network">${(snap?.status?.interfaces || []).length ? (snap.status.interfaces.map(i => html`<${KV} k=${`${i.name} · ${i.state || ''}`} mono>${[...(i.ipv4 || []), ...(i.ipv6 || [])].join('  ') || 'no address'}</${KV}>`)) : html`<p class="muted pad">No interfaces reported.</p>`}</${Card}></div></div>`;
}

function ConfigTab({ board }) {
  const base = JSON.stringify({ server_configs: board.server_configs || [], client_configs: board.client_configs || [] }, null, 2);
  const [text, setText] = useState(base), [busy, setBusy] = useState(false), lastBase = useRef(base);
  useEffect(() => { if (text === lastBase.current) setText(base); lastBase.current = base; }, [base]);
  let err = '', parsed = null;
  try { parsed = JSON.parse(text); if (!parsed || Array.isArray(parsed) || !Array.isArray(parsed.server_configs) || !Array.isArray(parsed.client_configs)) throw new Error('Needs "server_configs" and "client_configs" arrays'); } catch (e) { err = e.message; }
  const dirty = text !== base;
  const apply = async () => {
    if (!await askConfirm({ title: `Replace ${board.id}'s configuration?`, body: 'The daemon applies this complete document and replaces what it runs now.', confirm: 'Apply', danger: true })) return;
    setBusy(true); const ack = await runAck(board.id, 'Configuration push', () => invoke('configure_board', { id: board.id, server: parsed.server_configs, client: parsed.client_configs })); await reloadBoards(); setBusy(false); if (ack?.applied) setText(null);
  };
  return html`<${Card} title="Configuration" sub="The daemon's real configuration. Edits only take effect when you apply them." actions=${html`<${Btn} onClick=${() => setText(base)} disabled=${!dirty}>Revert</${Btn}><${Btn} kind="primary" busy=${busy} disabled=${!dirty || !!err} onClick=${apply}>Apply to device</${Btn}>`}>
    <textarea class=${`json ${err ? 'bad' : ''}`} spellcheck="false" value=${text ?? base} onInput=${e => setText(e.target.value)}></textarea>${err && html`<div class="banner error">${err}</div>`}</${Card}>`;
}

function LogsTab({ board, snap }) {
  const [q, setQ] = useState(''), lines = (snap?.log || []).filter(l => !q || l.toLowerCase().includes(q.toLowerCase())), mine = state.activity.filter(a => a.board === board.id).slice(-60).reverse();
  return html`<div class="cols"><div class="col wide"><${Card} title="Daemon log" actions=${html`<input class="search" placeholder="Filter" value=${q} onInput=${e => setQ(e.target.value)} /><${Copy} text=${lines.join('\n')} />`}>${lines.length ? html`<pre class="log">${lines.join('\n')}</pre>` : html`<p class="muted pad">No log lines.</p>`}</${Card}></div>
    <div class="col"><${Card} title="Activity">${mine.length ? html`<div class="feed">${mine.map(a => html`<div class=${`f ${a.level}`}><time>${new Date(a.at_ms).toLocaleTimeString()}</time><span>${a.message}</span></div>`)}</div>` : html`<p class="muted pad">Nothing yet.</p>`}</${Card}></div></div>`;
}

function DevicePage() {
  const { boards, snaps, route, now } = state, board = boards.find(b => b.id === route.id);
  if (!board) return html`<div class="page"><${Empty} icon="alert" title="Device not found">It may have been removed.</${Empty}></div>`;
  const snap = snapOf(snaps, board.id), hl = health(snap, now), tab = route.tab;
  const rename = async () => { const n = await askText({ title: 'Rename device', label: 'Name', value: board.id }); if (n && n !== board.id) { try { await invoke('rename_board', { id: board.id, newId: n }); await reloadBoards(); set({ snaps: await invoke('get_snapshots') }); go('device', n, tab); } catch (e) { toast('error', String(e)); } } };
  const forget = async () => {
    if (!await askConfirm({ title: `Remove ${board.id}?`, body: 'QCore deletes this device\'s room on the control plane, which frees one of your device slots, and then forgets the device. The daemon and its tunnels keep running, but QCore cannot reach it again until you pair it.', confirm: 'Remove', danger: true })) return;
    const run = force => invoke('remove_board', { id: board.id, force });
    const working = toast('ok', `Deleting ${board.id}'s room…`, { sticky: true });
    let report;
    try {
      try { report = await run(false); } catch (e) {
        dismissToast(working);
        if (!await askConfirm({ title: `Couldn't delete ${board.id}'s room`, body: `${e?.message || e} Nothing was removed. QCore can still forget the device, but its room then stays on the control plane and keeps using a device slot until the daemon stops using it and the room times out after a week without messages.`, confirm: 'Remove anyway', danger: true })) return;
        report = await run(true);
      }
    } catch (e) { toast('error', `Remove failed: ${e?.message || e}`); return; } finally { dismissToast(working); }
    await reloadBoards(); go('fleet'); toast(report?.room === 'kept' ? 'error' : 'ok', removalNotice(board.id, report));
  };
  return html`<div class="page"><header class="ph"><div><h1>${board.id} <${Pill} level=${hl.level}>${hl.label}</${Pill}></h1><p>${snap?.daemon?.host?.hostname ? `${snap.daemon.host.hostname} · ` : ''}last report ${ago(snap?.last_update_ms, now)}</p></div>
    <div class="row"><${Btn} icon="gear" onClick=${() => openModal('advancedEdit', { deviceId: board.id })}>Advanced Edit</${Btn}><${Btn} icon="refresh" busy=${state.busy[`${board.id}:refresh`]} disabled=${snap?.state !== 'ready' || snap?.pin === 'foreign'} onClick=${() => refreshStatus(board.id)}>Refresh</${Btn}><${Menu} items=${[{ label: 'Rename…', run: rename }, { label: 'Pairing key…', run: () => openModal('add', { pair: board.id }) }, { sep: 1 }, { label: 'Remove device…', danger: 1, run: forget }]} /></div></header>
    ${snap?.state === 'waiting_daemon' && html`<${Card} title="Waiting for the daemon" sub="This device has not joined yet."><${PairingSteps} board=${board} /></${Card}>`}
    ${snap?.state === 'backoff' && html`<div class="banner error"><b>Offline.</b> ${snap.last_error} <span class="muted">${snap.detail}</span></div>`}
    ${snap?.pin === 'foreign' && html`<div class="banner error"><b>Pinned to a different controller.</b> The daemon ignores commands from this controller (key ${short(snap.pinned_fingerprint, 10)}…, ours is ${short(state.fingerprint, 10)}…). Restore the original controller's backup, or delete <code>controller.json</code> in the daemon's state directory and restart it.</div>`}
    ${snap?.state === 'ready' && snap.daemon && !hasSeqInfo(snap) && html`<div class="banner info">This daemon runs an older release. Update it for exact sequence numbers, live rates and automatic configuration sync.</div>`}
    <div class="tabs">${['overview', 'config', 'logs'].map(t => html`<button class=${tab === t ? 'on' : ''} onClick=${() => go('device', board.id, t)}>${{ overview: 'Overview', config: 'Configuration', logs: 'Logs' }[t]}</button>`)}</div>
    ${tab === 'overview' && html`<${Overview} board=${board} snap=${snap} />`}${tab === 'config' && html`<${ConfigTab} board=${board} key=${board.id} />`}${tab === 'logs' && html`<${LogsTab} board=${board} snap=${snap} />`}</div>`;
}

function AdvancedEditDialog({ m }) {
  const board = state.boards.find(b => b.id === m.deviceId);
  const base = JSON.stringify({ server_configs: board?.server_configs || [], client_configs: board?.client_configs || [] }, null, 2);
  const [text, setText] = useState(base), [busy, setBusy] = useState(false);
  useEffect(() => { setText(base); }, [m.deviceId]);
  let parsed = null, err = '';
  try {
    parsed = JSON.parse(text);
    if (!parsed || Array.isArray(parsed) || !Array.isArray(parsed.server_configs) || !Array.isArray(parsed.client_configs)) throw new Error('JSON must contain "server_configs" and "client_configs" arrays.');
  } catch (e) { err = e.message; }
  const dirty = text !== base;
  const apply = async () => {
    if (err || !parsed) return;
    if (!await askConfirm({ title: `Replace ${board.id}'s configuration?`, body: 'This submits the complete JSON configuration to the selected device and replaces its current server/client configuration.', confirm: 'Apply JSON', danger: true })) return;
    setBusy(true);
    try {
      const ack = await runAck(board.id, 'Advanced JSON configuration push', () => invoke('configure_board', { id: board.id, server: parsed.server_configs, client: parsed.client_configs }));
      await reloadBoards();
      if (ack?.applied) { toast('ok', `Configuration applied to ${board.id}`); closeModal(); }
      else if (ack) toast('error', `Configuration was not applied: ${ackText(ack)}`);
    } catch (e) { toast('error', String(e.message || e)); }
    finally { setBusy(false); }
  };
  if (!board) return null;
  return html`<${Modal} title=${`Advanced Edit · ${board.id}`} sub="Edit the complete server/client configuration as JSON. Invalid JSON cannot be submitted." wide onClose=${() => closeModal()} foot=${html`<${Btn} onClick=${() => setText(base)} disabled=${!dirty}>Revert</${Btn}><${Btn} onClick=${() => closeModal()}>Cancel</${Btn}><${Btn} kind="primary" busy=${busy} disabled=${!dirty || !!err} onClick=${apply}>Submit JSON</${Btn}>`}>
    <textarea class=${`json ${err ? 'bad' : ''}`} spellcheck="false" value=${text} onInput=${e => setText(e.target.value)}></textarea>${err && html`<div class="banner error">${err}</div>`}
  </${Modal}>`;
}

function AddDialog({ m }) {
  const [name, setName] = useState(''), [code, setCode] = useState(randomHex(16)), [busy, setBusy] = useState(false), [err, setErr] = useState(''), [added, setAdded] = useState(m.pair || '');
  const [mode, setMode] = useState('installer'), [arch, setArch] = useState('x86_64'), [tpl, setTpl] = useState(null), [made, setMade] = useState(null);
  useEffect(() => { invoke('installer_templates').then(t => { setTpl(t); const first = t.find(x => x.available); if (first) setArch(first.arch); else setMode('manual'); }).catch(() => { setTpl([]); setMode('manual'); }); }, []);
  const board = state.boards.find(b => b.id === added), snap = snapOf(state.snaps, added), joined = snap?.state === 'ready';
  const chosen = (tpl || []).find(t => t.arch === arch);
  const submit = async e => {
    e.preventDefault(); setBusy(true); setErr('');
    try {
      if (mode === 'installer') { const r = await invoke('create_installer', { name: name.trim(), arch }); setMade(r); }
      else await invoke('add_board', { config: { id: name.trim(), access_code: code.trim().toLowerCase(), api_base: state.apiBase, daemon_pubkey: '', api_key: null, poll_ms: 1000, server_configs: [], client_configs: [], config_sha256: null } });
      await reloadBoards(); setAdded(name.trim());
    } catch (x) { setErr(String(x)); } finally { setBusy(false); }
  };
  if (added && board) return html`<${Modal} title=${joined ? `${added} is connected` : `Connect ${added}`} sub=${joined ? 'The daemon joined and the secure channel is up.' : board.enroll_secret ? 'Run the installer on the device. This updates automatically.' : 'Give the pairing key to the daemon. This updates automatically.'} onClose=${() => closeModal()} foot=${html`<${Btn} kind="primary" onClick=${() => { closeModal(); go('device', added); }}>${joined ? 'Open device' : 'Done'}</${Btn}>`}>
    ${made && !joined && html`<div class="banner info"><b>Installer saved:</b> <code class="sel">${made.path}</code> (${fmtBytes(made.bytes)}, ${made.arch})<div class="row mt"><${Btn} kind="sm" onClick=${() => invoke('reveal_in_finder', { path: made.path })}>Show in Finder</${Btn}><${Copy} text=${`sudo ./${made.fileName}`} label="Copy install command" /></div><small>It contains your API key and this device's secrets: copy it only to the device, then delete it.</small></div>`}
    ${joined ? html`<div class="okbox"><${Icon} n="check" s=${28} /><p>Ready. Next, connect it to another device from the Fleet page.</p></div>` : html`<${PairingSteps} board=${board} /><div class="waiting"><span class="spin"></span>${snap?.detail || 'Waiting for the daemon…'}</div>`}</${Modal}>`;
  const ok = name.trim() && (mode === 'installer' ? chosen?.available : isPairingKey(code));
  return html`<form><${Modal} title="Add device" sub="Pair a machine that runs the QNyx daemon." onClose=${() => closeModal()} foot=${html`<${Btn} type="button" onClick=${() => closeModal()}>Cancel</${Btn}><${Btn} kind="primary" busy=${busy} disabled=${!ok} onClick=${submit}>${mode === 'installer' ? 'Create installer' : 'Add device'}</${Btn}>`}>
    ${err && html`<div class="banner error">${err}</div>`}<${Field} label="Name" hint="Anything you will recognise, e.g. sfo-gateway"><input autofocus value=${name} onInput=${e => setName(e.target.value)} placeholder="Device name" /></${Field}>
    <div class="tabs"><button type="button" class=${mode === 'installer' ? 'on' : ''} onClick=${() => setMode('installer')}>Generate installer</button><button type="button" class=${mode === 'manual' ? 'on' : ''} onClick=${() => setMode('manual')}>Pair an existing agent</button></div>
    ${mode === 'installer' ? html`<${Field} label="Device CPU" hint="QCore builds a single file that installs QNyx, already pinned to this controller, with a fresh pairing key and enrollment secret. QCore starts waiting for the device immediately."><select value=${arch} onChange=${e => setArch(e.target.value)}>${(tpl || []).map(t => html`<option value=${t.arch} disabled=${!t.available}>Linux ${t.arch === 'x86_64' ? 'x86-64' : 'ARM64'}${t.available ? '' : ' (QNyx binary not found)'}</option>`)}</select></${Field}>
      ${chosen && !chosen.available && html`<small class="err">No QNyx ${chosen.arch} binary found. Put one at ${chosen.lookedIn[0]}.</small>`}`
    : html`<${Field} label="Pairing key" hint="128-bit key, 32 hex characters. A fresh one is generated for you; or paste the one already on the daemon. The first agent to join is trusted, so prefer the installer."><div class="row"><input class="mono" value=${code} onInput=${e => setCode(e.target.value.trim())} /><${Btn} type="button" onClick=${() => setCode(randomHex(16))}>Generate</${Btn}></div></${Field}>${code && !isPairingKey(code) && html`<small class="err">The key must be exactly 32 hexadecimal characters.</small>`}`}</${Modal}></form>`;
}

function ConnectDialog({ m }) {
  const { boards, snaps, now } = state, usable = b => isUsable(snapOf(snaps, b.id), now);
  const initialServerId = m.server || (m.client ? boards.find(b => b.id !== m.client && usable(b))?.id : boards.find(b => usable(b) && (b.server_configs || []).some(s => s.enabled !== false))?.id || boards.find(usable)?.id) || '';
  const [serverId, setServerId] = useState(initialServerId), server = boards.find(b => b.id === serverId);
  const initialInstance = (boards.find(b => b.id === initialServerId)?.server_configs || []).find(s => s.enabled !== false);
  const [picked, setPicked] = useState(m.client ? [m.client] : []), [inst, setInst] = useState(initialInstance ? String(initialInstance.server_id) : 'new'), [addr, setAddr] = useState(''), [custom, setCustom] = useState(''), [busy, setBusy] = useState(false), [err, setErr] = useState('');
  const [o, setO] = useState({ cover: false, mtu: '', data_port: '', full: false, routesRemote: '', routesLocal: '' });
  const [serverPort, setServerPort] = useState('51821');
  const choices = server ? ipv4Choices(snapOf(snaps, server.id)) : [], insts = (server?.server_configs || []).filter(s => s.enabled !== false);
  const address = (addr === '__custom' ? custom : addr || choices[0]?.ip || '').trim(), multi = picked.length > 1, nid = nextServerId(boards);
  const others = boards.filter(b => b.id !== serverId), skey = server && daemonKey(snapOf(snaps, server.id));
  const linked = b => inst !== 'new' && insts.some(s => String(s.server_id) === inst && (b.client_configs || []).some(c => c.server_pubkey === skey && Number(c.key_port) === Number(s.key_port)));
  const toggle = id => setPicked(p => (p.includes(id) ? p.filter(x => x !== id) : [...p, id]));
  const num = (v, lo, hi, w) => { v = String(v).trim(); if (!v) return null; const n = Number(v); if (!Number.isInteger(n) || n < lo || n > hi) throw new Error(`${w} must be ${lo}-${hi}`); return n; };
  const submit = async e => {
    e.preventDefault(); setBusy(true); setErr('');
    try {
      if (!server) throw new Error('Choose the server device'); if (!picked.length) throw new Error('Select at least one client'); if (!address) throw new Error('Enter the address clients should dial');
      const work = newWork(boards); const sid = inst === 'new' ? addServer(work, boards, server, serverPort.trim() === '' ? NaN : Number(serverPort)) : Number(inst);
      const opts = { cover: o.cover, mtu: num(o.mtu, 600, 1410, 'MTU'), data_port: multi ? null : num(o.data_port, 1, 65535, 'Data port'), full: !multi && o.full, routesRemote: multi ? [] : parseSubnets(o.routesRemote), routesLocal: multi ? [] : parseSubnets(o.routesLocal) };
      for (const id of picked) { const c = boards.find(b => b.id === id); addLink(work, { c, s: server, sid, addr: address, ckey: daemonKey(snapOf(snaps, c.id)), skey }, opts); }
      trimUnusedServers(work, boards, snaps); checkWork(work); const res = await pushWork(work);
      closeModal(); toast(res.warnings.length ? 'error' : 'ok', res.warnings.length ? `Applied with problems: ${res.warnings.join('; ')}` : `${picked.length} link${picked.length > 1 ? 's' : ''} configured`);
    } catch (x) { setErr(String(x.message || x)); } finally { setBusy(false); }
  };
  const sw = (k, v) => setO({ ...o, [k]: v });
  return html`<form><${Modal} wide title="Connect devices" sub="Clients dial the server over a post-quantum tunnel." onClose=${() => closeModal()} foot=${html`<${Btn} type="button" onClick=${() => closeModal()}>Cancel</${Btn}><${Btn} kind="primary" busy=${busy} onClick=${submit}>${picked.length > 1 ? `Connect ${picked.length} devices` : 'Connect'}</${Btn}>`}>
    ${err && html`<div class="banner error">${err}</div>`}
    <div class="grid2"><${Field} label="Server device"><select value=${serverId} onChange=${e => { const nextServer = boards.find(b => b.id === e.target.value); const firstInstance = (nextServer?.server_configs || []).find(s => s.enabled !== false); setServerId(e.target.value); setInst(firstInstance ? String(firstInstance.server_id) : 'new'); setAddr(''); setPicked(p => p.filter(x => x !== e.target.value)); }}>${boards.map(b => html`<option value=${b.id} disabled=${!usable(b)}>${b.id}${usable(b) ? '' : ` (${health(snapOf(snaps, b.id), now).label})`}</option>`)}</select></${Field}>
    <${Field} label="Server instance"><select value=${inst} onChange=${e => setInst(e.target.value)}>${nid ? html`<option value="new">New server (ID ${nid})</option>` : ''}${insts.map(s => html`<option value=${String(s.server_id)}>Server ${s.server_id} (port ${s.key_port})</option>`)}</select></${Field}></div>
    ${inst === 'new' && html`<${Field} label="Server key port" hint="UDP port, 1–65535. Ensure it is allowed through the host firewall and any NAT/router."><input type="text" inputMode="numeric" pattern="[0-9]*" value=${serverPort} onInput=${e => setServerPort(e.target.value.replace(/[^0-9]/g, '').slice(0, 5))} placeholder="51821" /></${Field}>`}
    <${Field} label="Address clients dial" hint="Use the server's public IP or DNS name if clients are outside its network."><select value=${addr || choices[0]?.ip || '__custom'} onChange=${e => setAddr(e.target.value)}>${choices.map(c => html`<option value=${c.ip}>${c.label}</option>`)}<option value="__custom">Other address…</option></select></${Field}>${(addr === '__custom' || !choices.length) && html`<input placeholder="e.g. 203.0.113.10" value=${custom} onInput=${e => { setAddr('__custom'); setCustom(e.target.value); }} />`}
    <div class="field"><span>Clients <button type="button" class="lnk" onClick=${() => setPicked(others.filter(b => usable(b) && !linked(b)).map(b => b.id))}>select all</button></span><div class="checks">${others.map(b => { const ok = usable(b), lk = linked(b); return html`<label class=${`check ${ok && !lk ? '' : 'off'}`}><input type="checkbox" disabled=${!ok || lk} checked=${picked.includes(b.id) && ok && !lk} onChange=${() => toggle(b.id)} /><span>${b.id}</span><small>${lk ? 'already linked' : ok ? '' : health(snapOf(snaps, b.id), now).label}</small></label>`; })}</div></div>
    <details><summary>Advanced options</summary><div class="adv"><label class="check"><input type="checkbox" checked=${o.cover} onChange=${e => sw('cover', e.target.checked)} /><span>Line obfuscation: padding and cover traffic</span></label>
      <div class="grid2"><${Field} label="Tunnel MTU"><input type="number" placeholder="1410 (default)" value=${o.mtu} onInput=${e => sw('mtu', e.target.value)} /></${Field}><${Field} label="UDP data port"><input type="number" disabled=${multi} placeholder="Random per connection" value=${o.data_port} onInput=${e => sw('data_port', e.target.value)} /></${Field}></div>
      <label class="check"><input type="checkbox" disabled=${multi} checked=${o.full && !multi} onChange=${e => sw('full', e.target.checked)} /><span>Full tunnel: route all of the client's IPv4 traffic through the server</span></label>
      <${Field} label="Subnets behind the server (installed on the client)"><input disabled=${multi} placeholder="192.168.50.0/24" value=${o.routesRemote} onInput=${e => sw('routesRemote', e.target.value)} /></${Field}><${Field} label="Subnets behind the client (installed on the server)"><input disabled=${multi} placeholder="192.168.60.0/24" value=${o.routesLocal} onInput=${e => sw('routesLocal', e.target.value)} /></${Field}>${multi && html`<small class="muted">Per-link options apply to one client at a time.</small>`}</div></details></${Modal}></form>`;
}

function SettingsDialog() {
  const [key, setKey] = useState(''), [busy, setBusy] = useState(false), fileRef = useRef();
  const [base, setBase] = useState(state.apiBase || ''), [busyBase, setBusyBase] = useState(false);
  const saveBase = async () => { setBusyBase(true); try { const apiBase = await invoke('save_api_base', { apiBase: base }); set({ apiBase }); setBase(apiBase); toast('ok', `QCtrl address set to ${apiBase}; devices are reconnecting`); } catch (e) { toast('error', String(e)); } finally { setBusyBase(false); } };
  const saveKey = async () => { setBusy(true); try { await invoke('save_api_key', { apiKey: key }); setKey(''); toast('ok', 'API key updated; devices are reconnecting'); } catch (e) { toast('error', String(e)); } finally { setBusy(false); } };
  const exportBackup = async () => {
    try { const [{ default: JSZip }, data] = [await import('jszip'), await invoke('export_backup')], zip = new JSZip(); zip.file('identity-seed.bin', new Uint8Array(data.seed)); zip.file('devices.json', JSON.stringify({ format: 'qcore-backup-v1', devices: data.devices }, null, 2)); zip.file('README.txt', 'QCore backup. identity-seed.bin is a secret 32-byte ML-DSA-87 seed. Store this ZIP securely. The API key is intentionally not included; enter it after reinstalling.');
      const bytes = await zip.generateAsync({ type: 'uint8array' }), path = await invoke('save_download', { name: `qcore-backup-${new Date().toISOString().slice(0, 10)}.zip`, bytes: Array.from(bytes) });
      toast('ok', `Backup saved to ${path}`, { sticky: true, action: { label: 'Show in Finder', run: () => invoke('reveal_in_finder', { path }) } }); } catch (e) { toast('error', `Backup failed: ${e}`); }
  };
  const restore = async e => {
    const file = e.target.files?.[0]; e.target.value = ''; if (!file) return;
    try { const { default: JSZip } = await import('jszip'), zip = await JSZip.loadAsync(file), sf = zip.file('identity-seed.bin'), df = zip.file('devices.json'); if (!sf || !df) throw new Error('The ZIP must contain identity-seed.bin and devices.json');
      const seed = await sf.async('uint8array'); if (seed.length !== 32) throw new Error('The identity seed must be exactly 32 bytes'); const doc = JSON.parse(await df.async('string')), devices = Array.isArray(doc) ? doc : doc.devices; if (!Array.isArray(devices)) throw new Error('The device list is invalid');
      if (!await askConfirm({ title: 'Restore this backup?', body: 'This replaces the controller identity and the device list, then restarts QCore.', confirm: 'Restore and restart', danger: true })) return;
      await invoke('restore_identity_seed', { seed: Array.from(seed) }); await invoke('restore_devices', { devices }); await invoke('restart_app'); } catch (x) { toast('error', `Restore failed: ${x.message || x}`); }
  };
  const [busyRotate, setBusyRotate] = useState(false);
  const rotate = async () => {
    const offline = state.snaps.filter(s => s.state !== 'ready' || s.pin !== 'mine').map(s => s.id);
    if (!await askConfirm({ title: 'Replace the controller identity?', body: `QCore creates a new ML-DSA-87 controller identity, sends it to every connected device signed by the current identity, and then restarts. Devices that do not accept it keep trusting only the old identity and can no longer be managed until they are reinstalled or the old identity is restored.${offline.length ? ` Not connected now: ${offline.join(', ')}.` : ''} The old identity is kept in the data folder as a retired seed. Export a new backup afterwards: old backups hold the old identity.`, confirm: 'Replace identity', danger: true })) return;
    setBusyRotate(true);
    try { const r = await invoke('rotate_controller');
      await askConfirm({ title: 'Controller identity replaced', body: `New fingerprint ${short(r.fingerprint, 32)}…. Moved: ${r.rotated.join(', ')}.${r.failed.length ? ` Still on the old identity: ${r.failed.join('; ')}.` : ''}${r.roomErrors.length ? ` Rooms not deleted: ${r.roomErrors.join('; ')}.` : ''} Old identity saved as ${r.retired}. QCore restarts now.`, confirm: 'Restart QCore' });
      await invoke('restart_app'); } catch (e) { toast('error', `Rotation failed: ${e?.message || e}`); } finally { setBusyRotate(false); }
  };
  return html`<${Modal} title="Settings" onClose=${() => closeModal()} wide>
    <h4>Control plane</h4><${Field} label="QCtrl address" hint="Changing it reconnects every device. New installers use this address; agents already installed keep the address they were installed with."><div class="row"><input class="mono" value=${base} onInput=${e => setBase(e.target.value)} autocomplete="off" spellcheck="false" /><${Btn} busy=${busyBase} disabled=${!base.trim() || base.trim() === state.apiBase} onClick=${saveBase}>Update</${Btn}></div></${Field}>
    <${Field} label="API key" hint="Saved only on this system."><div class="row"><input type="password" placeholder="Paste a new key to replace the saved one" value=${key} onInput=${e => setKey(e.target.value)} autocomplete="off" /><${Btn} kind="primary" busy=${busy} disabled=${!key.trim()} onClick=${saveKey}>Update</${Btn}></div></${Field}>
    <h4>This controller</h4><${KV} k="Fingerprint (SHA-256)" mono>${short(state.fingerprint, 32)}…</${KV}><div class="row mt"><${Copy} text=${state.fingerprint} label="Copy fingerprint" /><${Copy} text=${state.publicKey} label="Copy public key" /></div><p class="muted small">Installers pin this controller; agents paired by hand pin the first controller that reaches them. Compare this fingerprint with the one an installer or daemon reports.</p><div class="row mt"><${Btn} kind="danger" busy=${busyRotate} onClick=${rotate}>Replace controller identity…</${Btn}></div>
    <h4>Control plane CA</h4>${state.qctrlCa ? html`<${KV} k="QCtrl CA (SHA-256)" mono>${short(state.qctrlCa.fingerprint, 32)}…</${KV}><p class="muted small">QCore and every installer it builds accept only QCtrl certificates from this CA, over TLS 1.3 with ML-KEM-1024. Loaded from <code>${state.qctrlCa.path}</code>.</p>` : html`<div class="banner error">${state.qctrlCaError || 'No QCtrl CA is loaded.'}</div>`}
    <h4>Backup</h4><p class="muted small">The backup holds your controller identity (a private-key seed) and device list. The API key is not included.</p><div class="row"><${Btn} icon="download" onClick=${exportBackup}>Export backup</${Btn}><${Btn} icon="upload" onClick=${() => fileRef.current.click()}>Restore backup…</${Btn}><input ref=${fileRef} type="file" accept=".zip" hidden onChange=${restore} /></div>
    <h4>About</h4><${KV} k="Version">${state.version}</${KV}><${KV} k="Data folder" mono>${state.dataDir}</${KV}></${Modal}>`;
}

export function App() {
  useStore();
  useEffect(() => {
    const f = e => { if ((e.metaKey || e.ctrlKey) && e.key === 'n') { e.preventDefault(); openModal('add'); } if ((e.metaKey || e.ctrlKey) && e.key === ',') { e.preventDefault(); openModal('settings'); } };
    window.addEventListener('keydown', f); return () => window.removeEventListener('keydown', f);
  }, []);
  if (!state.ready) return html`<div class="welcome"><span class="spin big"></span></div>`;
  const m = state.modal;
  return html`${!state.hasApiKey ? html`<${KeyScreen} />` : html`<div class="app"><${Sidebar} /><main class="main">${state.route.page === 'device' ? html`<${DevicePage} />` : html`<${FleetPage} />`}</main></div>`}
    ${m?.type === 'add' && html`<${AddDialog} m=${m} />`}${m?.type === 'connect' && html`<${ConnectDialog} m=${m} />`}${m?.type === 'advancedEdit' && html`<${AdvancedEditDialog} m=${m} />`}${m?.type === 'settings' && html`<${SettingsDialog} />`}${m?.type === 'confirm' && html`<${ConfirmDialog} m=${m} />`}${m?.type === 'text' && html`<${TextDialog} m=${m} />`}<${Toasts} />`;
}
