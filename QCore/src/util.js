export const fmtBytes = n => {
  if (n == null || isNaN(n)) return '–';
  const u = ['B', 'KB', 'MB', 'GB', 'TB'];
  let i = 0, v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v >= 100 || i === 0 ? Math.round(v) : v.toFixed(1)} ${u[i]}`;
};
export const fmtRate = bps => (bps == null ? '–' : `${fmtBytes(bps)}/s`);
export const fmtDuration = s => {
  if (s == null) return '–';
  s = Math.max(0, Math.floor(s));
  if (s < 60) return `${s}s`;
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`;
  if (s < 86400) return `${Math.floor(s / 3600)}h ${Math.floor((s % 3600) / 60)}m`;
  return `${Math.floor(s / 86400)}d ${Math.floor((s % 86400) / 3600)}h`;
};
export const ago = (ms, now = Date.now()) => {
  if (!ms) return 'never';
  const s = Math.max(0, Math.round((now - ms) / 1000));
  return s < 3 ? 'just now' : `${fmtDuration(s)} ago`;
};
export const short = (s, n = 8) => (s ? String(s).slice(0, n) : '–');
export const shortKey = v => (v ? `${v.slice(0, 12)}…${v.slice(-8)}` : '–');
export const fmtKb = kb => (kb == null ? '–' : fmtBytes(kb * 1024));
export const clone = v => JSON.parse(JSON.stringify(v ?? null));

export const randomHex = bytes => {
  const a = new Uint8Array(bytes);
  crypto.getRandomValues(a);
  return [...a].map(b => b.toString(16).padStart(2, '0')).join('');
};
export const isPairingKey = s => /^[0-9a-fA-F]{32}$/.test(String(s || '').trim());

export async function copyText(text) {
  try { await navigator.clipboard.writeText(text); return true; } catch {  }
  try {
    const t = document.createElement('textarea');
    t.value = text; t.style.position = 'fixed'; t.style.opacity = '0';
    document.body.appendChild(t); t.select();
    const ok = document.execCommand('copy'); t.remove(); return ok;
  } catch { return false; }
}

export function normalizeCidr(text) {
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(String(text).trim());
  if (!m) throw new Error(`"${text}" is not a network like 192.168.50.0/24`);
  const o = m.slice(1, 5).map(Number), len = Number(m[5]);
  if (o.some(n => n > 255) || len > 32) throw new Error(`"${text}" is out of range`);
  const ip = ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
  const mask = len === 0 ? 0 : (0xffffffff << (32 - len)) >>> 0;
  if ((ip & mask) >>> 0 !== ip) {
    const net = (ip & mask) >>> 0;
    throw new Error(`"${text}" has host bits set; did you mean ${[net >>> 24, (net >>> 16) & 255, (net >>> 8) & 255, net & 255].join('.')}/${len}?`);
  }
  return `${o.join('.')}/${len}`;
}
export const parseSubnets = text =>
  String(text || '').split(/[\s,]+/).map(x => x.trim()).filter(Boolean).map(normalizeCidr);

export const removalNotice = (id, report) => ({
  destroyed: `${id} removed. Its room was deleted, so the device slot is free again.`,
  already_gone: `${id} removed. Its room had already been deleted on the control plane.`,
  kept: `${id} removed from QCore, but its room still exists on the control plane and keeps using a device slot.`,
}[report?.room] || `${id} removed`);
