import { clone } from './util.js';

export const KEY_PORT_BASE = 51820;
export const keyDir = sid => `/etc/qnyx/approved-server-keys/server-${sid}`;

export const snapOf = (snaps, id) => snaps.find(s => s.id === id);
export const daemonKey = snap => snap?.daemon_pubkey || snap?.status?.daemon?.pubkey || '';
export const statusIntervalSecs = snap => snap?.daemon?.limits?.status_interval_secs || 30;
export const staleMs = snap => Math.max(45000, 3 * statusIntervalSecs(snap) * 1000);
export const isStale = (snap, now) => !snap?.last_update_ms || now - snap.last_update_ms > staleMs(snap);
export const hasSeqInfo = snap => snap?.daemon?.protocol >= 2;

export const isUsable = (snap, now = Date.now()) =>
  snap?.state === 'ready' && !!daemonKey(snap) && snap.pin !== 'foreign' && !isStale(snap, now);

export function health(snap, now = Date.now()) {
  if (!snap) return { level: 'idle', label: 'Starting', detail: 'Starting up' };
  switch (snap.state) {
    case 'backoff': return { level: 'error', label: 'Offline', detail: snap.last_error || 'Connection lost' };
    case 'connecting': return { level: 'idle', label: 'Connecting', detail: snap.detail || 'Signing in' };
    case 'waiting_daemon': return { level: 'idle', label: 'Waiting for daemon', detail: snap.detail };
    case 'handshaking': return { level: 'idle', label: 'Securing channel', detail: snap.detail };
    case 'syncing': return { level: 'idle', label: 'Syncing', detail: snap.detail };
    default: break;
  }
  if (snap.pin === 'foreign') return { level: 'error', label: 'Pinned elsewhere', detail: 'This daemon only accepts commands from a different controller key.' };
  if (isStale(snap, now)) return { level: 'warn', label: 'Not responding', detail: 'No report from the daemon for a while.' };
  const issues = snap.status?.issues || [];
  if (issues.some(i => i.severity === 'error')) return { level: 'warn', label: 'Needs attention', detail: issues.find(i => i.severity === 'error').message };
  if (issues.some(i => i.severity === 'warn')) return { level: 'warn', label: 'Needs attention', detail: issues.find(i => i.severity === 'warn').message };
  return { level: 'ok', label: 'Online', detail: '' };
}

export function ipv4Choices(snap) {
  const out = [];
  for (const i of snap?.status?.interfaces || []) for (const a of i.ipv4 || []) {
    const ip = a.split('/')[0];
    if (ip.startsWith('127.') || ip.startsWith('169.254.')) continue;
    out.push({ ip, label: `${ip} · ${i.name}` });
  }
  return out;
}

export function nextServerId(boards, work = null) {
  const used = new Set(boards.flatMap(b => (work?.get(b.id)?.server || b.server_configs || []).map(s => Number(s.server_id))));
  for (let i = 1; i <= 255; i++) if (!used.has(i)) return i;
  return null;
}

export const newWork = boards => new Map(boards.map(b => [b.id, { server: clone(b.server_configs || []), client: clone(b.client_configs || []) }]));

export function addLink(work, { c, s, sid, addr, ckey, skey }, o = {}) {
  const sw = work.get(s.id), cw = work.get(c.id);
  const srv = sw.server.find(x => Number(x.server_id) === Number(sid));
  if (!srv) throw new Error(`${s.id} has no server ${sid}`);
  if (!ckey || !skey) throw new Error('Both daemons must be online so their identity keys are known');
  if (cw.client.some(x => x.server_pubkey === skey && Number(x.key_port) === Number(srv.key_port))) throw new Error(`${c.id} is already linked to ${s.id} (server ${sid})`);
  if (cw.client.some(x => x.peer === addr && Number(x.key_port) === Number(srv.key_port))) throw new Error(`${c.id} already has a client for ${addr}:${srv.key_port}`);
  srv.approved_pubkeys = [...new Set([...(srv.approved_pubkeys || []), ckey])];
  cw.client.push({ peer: addr, key_port: Number(srv.key_port), data_port: o.data_port ?? null, mtu: o.mtu ?? null, cover: !!o.cover, full_tunnel: !!o.full, server_pubkey: skey, routes: o.routesRemote || [], enabled: true });
  if ((o.routesLocal || []).length) srv.routes = [...(srv.routes || []).filter(r => r.pubkey !== ckey), { pubkey: ckey, subnets: o.routesLocal }];
}

export function addServer(work, boards, board, requestedPort = null) {
  const sid = nextServerId(boards, work);
  if (!sid) throw new Error('No free server ID (255 in use)');
  const port = requestedPort == null ? KEY_PORT_BASE + sid : Number(requestedPort), w = work.get(board.id);
  if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error('Server key port must be between 1 and 65535');
  if (w.server.some(s => Number(s.key_port) === port)) throw new Error(`Key port ${port} is already used on ${board.id}`);
  w.server.push({ server_id: sid, key_port: port, approved_pubkeys_dir: keyDir(sid), approved_pubkeys: [], routes: [], enabled: true });
  return sid;
}

export function trimUnusedServers(work, boards, snaps) {
  const keyByBoard = new Map(boards.map(b => [b.id, daemonKey(snapOf(snaps, b.id))]));
  const used = new Set();
  for (const [, w] of work) {
    for (const client of w.client || []) {
      if (client.enabled === false || !client.server_pubkey) continue;
      used.add(`${client.server_pubkey}:${Number(client.key_port)}`);
    }
  }
  for (const [boardId, w] of work) {
    const serverKey = keyByBoard.get(boardId);
    w.server = (w.server || []).filter(server => used.has(`${serverKey}:${Number(server.key_port)}`));
  }
}

export function checkWork(work) {
  const ids = new Set();
  for (const [id, w] of work) {
    for (const server of w.server || []) {
      const sid = Number(server.server_id);
      if (!Number.isInteger(sid) || sid < 1 || sid > 255) throw new Error(`${id}: server ID must be 1-255`);
      if (ids.has(sid)) throw new Error(`Server ID ${sid} is duplicated in the mesh`);
      ids.add(sid);
    }
    const full = w.client.filter(c => c.full_tunnel && c.enabled !== false).length;
    const routes = w.client.some(c => (c.routes || []).length) || w.server.some(s => (s.routes || []).some(r => r.subnets.length));
    if (full > 1) throw new Error(`${id}: only one client may use full tunnel`);
    if (full && routes) throw new Error(`${id}: routed subnets cannot be combined with full tunnel on the same device`);
  }
}

export function changedWork(work, boards) {
  const differs = (b, w, k) => JSON.stringify(w[k]) !== JSON.stringify((k === 'server' ? b.server_configs : b.client_configs) || []);
  return boards
    .filter(b => work.has(b.id) && (differs(b, work.get(b.id), 'server') || differs(b, work.get(b.id), 'client')))
    .sort((a, b) => Number(differs(b, work.get(b.id), 'server')) - Number(differs(a, work.get(a.id), 'server')))
    .map(b => ({ id: b.id, ...work.get(b.id) }));
}

const clientStatus = (snap, cfg) => (snap?.status?.clients || []).find(x => x.peer === String(cfg.peer).trim() && Number(x.key_port) === Number(cfg.key_port));

export function deriveLinks(boards, snaps, now = Date.now()) {
  const links = [];
  for (const c of boards) {
    const csnap = snapOf(snaps, c.id);
    (c.client_configs || []).forEach((cfg, index) => {
      const s = boards.find(b => b.id !== c.id && daemonKey(snapOf(snaps, b.id)) && cfg.server_pubkey === daemonKey(snapOf(snaps, b.id)));
      const ssnap = s && snapOf(snaps, s.id);
      const srvCfg = s && (s.server_configs || []).find(x => Number(x.key_port) === Number(cfg.key_port));
      const st = clientStatus(csnap, cfg);
      let state;
      if (cfg.enabled === false) state = 'disabled';
      else if (!isUsable(csnap, now)) state = 'unknown';
      else if (!st) state = 'idle';
      else state = { established: 'up', backoff: 'down', stopped: 'idle' }[st.phase] || 'connecting';
      const session = ssnap?.status?.servers?.flatMap(x => (x.server_id === srvCfg?.server_id ? x.sessions || [] : []))
        .find(x => x.identity_sha256 && x.identity_sha256 === csnap?.daemon_fingerprint);
      links.push({
        key: `${c.id}#${index}`, client: c.id, index, cfg, server: s?.id || null, serverId: srvCfg?.server_id ?? null,
        target: `${cfg.peer}:${cfg.key_port}`, state, status: st || null, session: session || null,
        error: st?.last_error || null, rxBps: st?.traffic?.rx_bps ?? null, txBps: st?.traffic?.tx_bps ?? null,
      });
    });
  }
  return links;
}

export function serverInstances(board, snap, boards, snaps) {
  const byKey = new Map(boards.map(b => [daemonKey(snapOf(snaps, b.id)), b.id]).filter(([k]) => k));
  const byFp = new Map(boards.map(b => [snapOf(snaps, b.id)?.daemon_fingerprint, b.id]).filter(([k]) => k));
  return (board.server_configs || []).map(cfg => {
    const st = (snap?.status?.servers || []).find(x => Number(x.server_id) === Number(cfg.server_id));
    return {
      cfg, status: st || null,
      approved: (cfg.approved_pubkeys || []).map(k => ({ key: k, device: byKey.get(k) || null })),
      sessions: (st?.sessions || []).map(s => ({ ...s, device: byFp.get(s.identity_sha256) || null })),
    };
  });
}

export function removeLink(work, boards, snaps, link, revoke = true) {
  const cw = work.get(link.client);
  const at = cw.client.findIndex(x => x.peer === link.cfg.peer && Number(x.key_port) === Number(link.cfg.key_port) && (x.server_pubkey || '') === (link.cfg.server_pubkey || ''));
  if (at < 0) throw new Error('That link no longer exists. Refresh and try again.');
  cw.client.splice(at, 1);
  if (revoke && link.server) {
    const ckey = daemonKey(snapOf(snaps, link.client));
    const srv = work.get(link.server).server.find(x => Number(x.key_port) === Number(link.cfg.key_port));
    if (srv && ckey) {
      srv.approved_pubkeys = (srv.approved_pubkeys || []).filter(k => k !== ckey);
      srv.routes = (srv.routes || []).filter(r => r.pubkey !== ckey);
    }
  }
}

export function attention(boards, snaps, now = Date.now()) {
  const out = [], rank = { error: 0, warn: 1, info: 2 };
  for (const b of boards) {
    const snap = snapOf(snaps, b.id), h = health(snap, now);
    if (!snap) continue;
    if (snap.state === 'backoff') out.push({ id: `${b.id}:conn`, level: 'error', board: b.id, title: `${b.id} is offline`, detail: snap.last_error || 'Connection lost', action: 'open' });
    else if (snap.state === 'waiting_daemon') out.push({ id: `${b.id}:wait`, level: 'info', board: b.id, title: `Waiting for ${b.id}'s daemon`, detail: b.enroll_secret ? 'Run this device\'s installer on it (sudo ./qnyx-install-…).' : 'Put this device\'s pairing key in its access-code file and start qnyxd.', action: 'pairing' });
    else if (snap.pin === 'foreign') out.push({ id: `${b.id}:pin`, level: 'error', board: b.id, title: `${b.id} is pinned to another controller`, detail: 'Restore that controller\'s backup, or delete controller.json on the device and restart qnyxd to pin this controller.', action: 'open' });
    else if (h.label === 'Not responding') out.push({ id: `${b.id}:stale`, level: 'warn', board: b.id, title: `${b.id} stopped reporting`, detail: 'The daemon may be stopped or offline.', action: 'refresh' });
    if (snap.state !== 'ready') continue;
    for (const [n, i] of (snap.status?.issues || []).entries()) {
      if (i.severity === 'info') continue;
      const m = /^client-(.+):(\d+)$/.exec(i.scope || '');
      out.push({ id: `${b.id}:${i.scope}:${i.code}:${n}`, level: i.severity === 'error' ? 'error' : 'warn', board: b.id, title: `${b.id} · ${i.scope}`, detail: i.message, action: m ? 'client' : 'open', peer: m?.[1], keyPort: m ? Number(m[2]) : undefined });
    }
  }
  return out.sort((a, b) => rank[a.level] - rank[b.level]);
}
