import { useEffect, useState } from 'preact/hooks';
import { invoke, listen, initBackend } from './backend.js';
import { changedWork } from './model.js';

export const state = {
  ready: false, version: '', fingerprint: '', publicKey: '', dataDir: '', apiBase: '', hasApiKey: false,
  boards: [], snaps: [], activity: [],
  route: { page: 'fleet', id: null, tab: 'overview' },
  modal: null, toasts: [], now: Date.now(), busy: {},
};

const subs = new Set();
export function set(patch) {
  Object.assign(state, typeof patch === 'function' ? patch(state) : patch);
  subs.forEach(f => f());
}
export function useStore() {
  const [, tick] = useState(0);
  useEffect(() => { const f = () => tick(n => n + 1); subs.add(f); return () => subs.delete(f); }, []);
  return state;
}

let toastId = 0;
export function toast(kind, text, opts = {}) {
  const id = ++toastId;
  set({ toasts: [...state.toasts.slice(-3), { id, kind, text, action: opts.action }] });
  const ms = opts.sticky ? 0 : kind === 'error' ? 9000 : 4200;
  if (ms) setTimeout(() => dismissToast(id), ms);
  return id;
}
export const dismissToast = id => set({ toasts: state.toasts.filter(t => t.id !== id) });

export const askConfirm = opts => new Promise(resolve => set({ modal: { type: 'confirm', ...opts, resolve } }));
export const askText = opts => new Promise(resolve => set({ modal: { type: 'text', ...opts, resolve } }));
export const openModal = (type, props = {}) => set({ modal: { type, ...props } });
export function closeModal(result) {
  const m = state.modal;
  set({ modal: null });
  m?.resolve?.(result);
}

export const go = (page, id = null, tab = 'overview') => {
  set({ route: { page, id, tab } });
  try { localStorage.setItem('qcore.route', JSON.stringify({ page, id, tab })); } catch {  }
};

export function logAct(board, level, message) {
  const a = { board: board || '', at_ms: Date.now(), level, message };
  set({ activity: [...state.activity.slice(-399), a] });
}

function upsertSnap(s) {
  const i = state.snaps.findIndex(x => x.id === s.id);
  const snaps = state.snaps.slice();
  if (i >= 0) snaps[i] = s; else snaps.push(s);
  set({ snaps });
}

export async function reloadBoards() {
  const d = await invoke('initial_state');
  set({ boards: d.boards || [] });
}

export async function init() {
  await initBackend();
  const d = await invoke('initial_state');
  let saved = null;
  try { saved = JSON.parse(localStorage.getItem('qcore.route') || 'null'); } catch {  }
  const route = saved?.page === 'device' && d.boards.some(b => b.id === saved.id) ? saved : { page: 'fleet', id: null, tab: 'overview' };
  set({
    ready: true, version: d.version, fingerprint: d.fingerprint, publicKey: d.publicKey, dataDir: d.dataDir, apiBase: d.apiBase,
    hasApiKey: d.hasApiKey, qctrlCa: d.qctrlCa || null, qctrlCaError: d.qctrlCaError || null, boards: d.boards, snaps: d.snapshots, activity: d.activity || [], route,
  });
  await listen('fleet://snapshot', upsertSnap);
  await listen('fleet://removed', id => set({ snaps: state.snaps.filter(s => s.id !== id) }));
  await listen('fleet://activity', a => set({ activity: [...state.activity.slice(-399), a] }));
  await listen('fleet://config', async c => {
    await reloadBoards();
    if (c.changed) logAct(c.board, 'info', 'Configuration was changed outside QCore; the daemon\'s real configuration was loaded.');
  });
  setInterval(() => set({ now: Date.now() }), 2000);
  setInterval(async () => { try { set({ snaps: await invoke('get_snapshots') }); } catch {  } }, 15000);
}

export const ackText = ack => (ack.errors?.length ? ack.errors.join('; ') : ack.changes?.length ? ack.changes.join('; ') : 'No changes were needed');

export async function runAck(board, label, fn, { key, quiet } = {}) {
  if (key) set({ busy: { ...state.busy, [key]: true } });
  try {
    const ack = await fn();
    if (ack.ok) {
      if (!quiet) toast('ok', `${label}: ${ackText(ack)}`);
      logAct(board, 'info', `${label}: ${ackText(ack)}`);
    } else {
      toast('error', `${label} reported a problem: ${ackText(ack)}`);
      logAct(board, 'error', `${label}: ${ackText(ack)}`);
    }
    return ack;
  } catch (e) {
    const msg = String(e?.message || e);
    toast('error', `${label} failed: ${msg}`);
    logAct(board, 'error', `${label} failed: ${msg}`);
    return null;
  } finally {
    if (key) { const b = { ...state.busy }; delete b[key]; set({ busy: b }); }
  }
}

export const sendCommand = (board, label, command, opts) => runAck(board, label, () => invoke('send_command', { id: board, command }), opts);
export const refreshStatus = id => sendCommand(id, 'Status refresh', { op: 'status' }, { key: `${id}:refresh`, quiet: true });

export async function pushWork(work) {
  const changes = changedWork(work, state.boards);
  const warnings = [];
  try {
    for (const w of changes) {
      const ack = await invoke('configure_board', { id: w.id, server: w.server, client: w.client });
      logAct(w.id, ack.ok ? 'info' : 'warn', `Configuration ${ack.applied ? 'applied' : 'rejected'}: ${ackText(ack)}`);
      if (!ack.applied) throw new Error(`${w.id}: ${ackText(ack)}`);
      if (!ack.ok) warnings.push(`${w.id}: ${ackText(ack)}`);
    }
  } finally {
    await reloadBoards();
  }
  return { devices: changes.length, warnings };
}
