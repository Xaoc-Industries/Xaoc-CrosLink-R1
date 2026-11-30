import { invoke as tauriInvoke } from '@tauri-apps/api/core';
import { listen as tauriListen } from '@tauri-apps/api/event';

export const inTauri = typeof window !== 'undefined' && !!window.__TAURI_INTERNALS__;
let demo = null;

export async function initBackend() {
  if (!inTauri) demo = (await import('./demo.js')).createDemo();
}
export const invoke = (cmd, args) => (demo ? demo.invoke(cmd, args) : tauriInvoke(cmd, args));
export const listen = async (event, cb) =>
  demo ? demo.listen(event, cb) : tauriListen(event, e => cb(e.payload));
