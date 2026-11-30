const b64 = n => btoa(String.fromCharCode(...new Uint8Array(24).fill(n)));
const mk = (id, n, extra = {}) => ({ id, state: 'ready', detail: '', pin: 'mine', next_seq: 5, sequence: 4, in_sync: true, busy: false, last_error: null, last_update_ms: Date.now(),
  daemon_pubkey: b64(n), daemon_fingerprint: `fp${n}`.padEnd(64, String(n)), pinned_fingerprint: 'c0ffee'.padEnd(64, '1'), config_sha256: 'ab12'.padEnd(64, '3'), log: [], events: [], ...extra });
const ifaces = ip => [{ name: 'eth0', state: 'up', mtu: 1500, ipv4: [ip + '/24'], ipv6: [] }];
const daemon = (n, host, extra = {}) => ({ protocol: 2, version: '1.0.0', pubkey: b64(n), pubkey_sha256: `fp${n}`.padEnd(64, String(n)), uptime_secs: 86400 * 3 + 4000, time_unix_ms: Date.now(), next_seq: 5, desired_sha256: 'ab12'.padEnd(64, '3'),
  host: { hostname: host, os: 'Debian GNU/Linux 12', kernel: '6.1.0', arch: 'x86_64', cpus: 4, load: [0.31, 0.22, 0.18], mem_total_kb: 8e6, mem_available_kb: 5.2e6, root: true },
  limits: { status_interval_secs: 10 }, controller: { pinned: true, last_seq: 4, next_seq: 5 }, board: { initiator: true, handshake_age_secs: 420 }, ...extra });

export function createDemo() {
  const cb = {};
  const emit = (e, p) => (cb[e] || []).forEach(f => f(p));
  const boards = [
    { id: 'edge-sfo', access_code: 'a1'.repeat(16), server_configs: [{ server_id: 1, key_port: 51821, approved_pubkeys_dir: '/etc/qnyx/approved-server-keys/server-1', approved_pubkeys: [b64(2), b64(9)], routes: [], enabled: true }], client_configs: [] },
    { id: 'edge-nyc', access_code: 'b2'.repeat(16), server_configs: [], client_configs: [{ peer: '203.0.113.10', key_port: 51821, data_port: null, mtu: null, cover: true, full_tunnel: false, server_pubkey: b64(1), routes: ['10.20.0.0/24'], enabled: true }] },
    { id: 'lab-pi', access_code: 'c3'.repeat(16), server_configs: [], client_configs: [] },
    { id: 'office', access_code: 'd4'.repeat(16), server_configs: [], client_configs: [] },
  ];
  const snaps = [
    mk('edge-sfo', 1, { daemon: daemon(1, 'sfo-gw-01'), status: { interfaces: ifaces('203.0.113.10'), clients: [], issues: [{ severity: 'warn', scope: 'server-1/net2', code: 'route_error', message: '192.168.9.0/24: route already exists' }],
      servers: [{ id: 'server-1', server_id: 1, key_port: 51821, phase: 'listening', running: true, approved_keys: 2, sessions: [
        { net_id: 1, iface: 'qnx101', tunnel_ip: '10.1.1.2', peer_tunnel_ip: '10.1.1.1', kex_peer: '198.51.100.7', identity_sha256: 'fp2'.padEnd(64, '2'), uptime_secs: 7200, traffic: { rx_bytes: 5e8, tx_bytes: 2e8, rx_bps: 120000, tx_bps: 48000 } }] }],
      desired: { sha256: 'ab12'.padEnd(64, '3') } }, log: ['2026-10-26 00:01:10 applied seq 3: 1 change(s), 0 error(s)', '2026-10-26 00:02:44 controller key pinned from seq 0 message'], events: [{ source: 'server-1', kind: 'listening', detail: 'port 51821' }] }),
    mk('edge-nyc', 2, { daemon: daemon(2, 'nyc-edge-02', { next_seq: 9, controller: { pinned: true, last_seq: 8, next_seq: 9 } }), next_seq: 9, sequence: 8, status: { interfaces: ifaces('198.51.100.7'), servers: [], issues: [],
      clients: [{ id: 'client-203.0.113.10:51821', peer: '203.0.113.10', key_port: 51821, phase: 'established', iface: 'qnx1', tunnel_ip: '10.1.1.1', uptime_secs: 7190, rekeys: 3, routes: { installed: ['10.20.0.0/24'], errors: [] }, traffic: { rx_bytes: 2e8, tx_bytes: 5e8, rx_bps: 48000, tx_bps: 120000 } }] }, log: ['2026-10-26 00:03:00 client up'] }),
    mk('lab-pi', 3, { state: 'waiting_daemon', detail: 'Waiting for the daemon to join with this pairing key', pin: 'unknown', next_seq: null, daemon: {}, status: {}, last_update_ms: 0 }),
    mk('office', 4, { state: 'backoff', detail: 'Reconnecting in 16s', last_error: 'Cannot reach the control plane. Check the network connection.', last_update_ms: Date.now() - 600000, daemon: daemon(4, 'office-nuc'), status: { interfaces: ifaces('192.0.2.44'), clients: [], servers: [], issues: [] } }),
  ];
  const tick = () => {
    for (const s of snaps) if (s.state === 'ready') {
      s.last_update_ms = Date.now();
      for (const c of s.status.clients || []) { c.traffic.rx_bps = 40000 + Math.random() * 20000 | 0; c.traffic.tx_bps = 100000 + Math.random() * 40000 | 0; }
      for (const v of s.status.servers || []) for (const x of v.sessions || []) { x.traffic.rx_bps = 100000 + Math.random() * 40000 | 0; x.traffic.tx_bps = 40000 + Math.random() * 20000 | 0; }
      emit('fleet://snapshot', structuredClone(s));
    }
  };
  setInterval(tick, 1500);
  const sleep = ms => new Promise(r => setTimeout(r, ms));
  const ackFor = (id, over = {}) => { const s = snaps.find(x => x.id === id); const seq = s.next_seq; s.next_seq++; s.sequence = seq; s.daemon.next_seq = s.next_seq; emit('fleet://snapshot', structuredClone(s)); return { seq, ok: true, applied: true, code: null, changes: [], errors: [], next_seq: s.next_seq, desired_sha256: s.config_sha256, config: null, ...over }; };
  const api = {
    initial_state: () => ({ version: '1.0.0', fingerprint: 'c0ffee'.padEnd(64, '1'), publicKey: 'MIIE'.padEnd(60, 'x'), dataDir: '~/Library/Application Support/QNyx', apiBase: 'https://xaocindustries.com:8080', hasApiKey: localStorage.getItem('demo.nokey') !== '1', qctrlCa: { fingerprint: '9a4068ef'.padEnd(64, '0'), path: '/Applications/QCore.app/Contents/Resources/resources/qctrl/qctrl-ca.pem' }, boards: structuredClone(boards), snapshots: structuredClone(snaps), activity: [
      { board: 'edge-sfo', at_ms: Date.now() - 90000, level: 'info', message: 'server-1: listening port 51821' }, { board: 'office', at_ms: Date.now() - 60000, level: 'error', message: 'Connection lost: Cannot reach the control plane. Check the network connection.' }] }),
    get_snapshots: () => structuredClone(snaps),
    save_api_key: () => { localStorage.removeItem('demo.nokey'); },
    save_api_base: ({ apiBase }) => { const b = apiBase.trim().replace(/\/+$/, ''); if (!b) throw 'Enter the QCtrl address'; return b.includes('://') ? b : `https://${b}`; },
    add_board: ({ config }) => { boards.push({ ...config, server_configs: [], client_configs: [] }); snaps.push(mk(config.id, 7, { state: 'waiting_daemon', pin: 'unknown', next_seq: null, daemon: {}, status: {}, last_update_ms: 0 })); emit('fleet://snapshot', structuredClone(snaps.at(-1)));
      setTimeout(() => { const s = snaps.at(-1); Object.assign(s, mk(config.id, 7, { daemon: daemon(7, config.id + '-host'), status: { interfaces: ifaces('192.0.2.77'), clients: [], servers: [], issues: [] } })); emit('fleet://snapshot', structuredClone(s)); }, 3500); },
    installer_templates: () => [{ arch: 'x86_64', available: true, lookedIn: ['~/Library/Application Support/QNyx/installers/qnyx-linux-x86_64'] }, { arch: 'aarch64', available: false, lookedIn: ['~/Library/Application Support/QNyx/installers/qnyx-linux-aarch64'] }],
    create_installer: ({ name, arch }) => { api.add_board({ config: { id: name, access_code: 'e5'.repeat(16), enroll_secret: 'installer' } }); return { path: `/Users/demo/Downloads/qnyx-install-${name}-${arch}`, fileName: `qnyx-install-${name}-${arch}`, arch, bytes: 3527000, controllerFingerprint: 'c0ffee'.padEnd(64, '1') }; },
    rename_board: ({ id, new_id }) => { boards.find(b => b.id === id).id = new_id; snaps.find(s => s.id === id).id = new_id; },
    remove_board: async ({ id, force }) => {
      await sleep(600);
      const offline = localStorage.getItem('demo.removefail') === '1';
      if (offline && !force) throw 'Cannot reach the control plane. Check the network connection.';
      boards.splice(boards.findIndex(b => b.id === id), 1); snaps.splice(snaps.findIndex(s => s.id === id), 1); emit('fleet://removed', id);
      return { room: offline ? 'kept' : 'destroyed' };
    },
    send_command: async ({ id, command }) => { await sleep(700); const s = snaps.find(x => x.id === id); if (s.state !== 'ready') throw `${id} is offline right now`;
      if (command.op === 'exec') return ackFor(id, { changes: [`$ ${command.cmd}\nexit: 0\n(demo fleet; no real shell is run)`] });
      return ackFor(id, { changes: [command.op === 'status' ? 'status refreshed' : `${command.op} done`] }); },
    configure_board: async ({ id, server, client }) => { await sleep(900); const b = boards.find(x => x.id === id); b.server_configs = server; b.client_configs = client; return ackFor(id, { changes: ['configuration applied'] }); },
    export_backup: () => ({ seed: Array(32).fill(7), devices: boards }), restore_identity_seed: () => {}, rotate_controller: async () => { await sleep(900); return { fingerprint: 'feed'.padEnd(64, '2'), rotated: snaps.filter(s => s.state === 'ready').map(s => s.id), failed: snaps.filter(s => s.state !== 'ready').map(s => `${s.id}: not connected`), roomErrors: [], retired: '~/Library/Application Support/QNyx/controller.retired-demo.seed' }; }, restore_devices: () => {},
    save_download: ({ name }) => `/Users/demo/Downloads/${name}`, reveal_in_finder: () => {}, restart_app: () => location.reload(),
  };
  return { invoke: async (cmd, args) => api[cmd](args || {}), listen: async (e, f) => { (cb[e] ||= []).push(f); }, _snaps: snaps, _boards: boards };
}
