import { h, render } from 'preact';
import { App } from './ui.js';
import { init } from './store.js';
import './style.css';

render(h(App), document.querySelector('#app'));
init().catch(e => { document.querySelector('#app').innerHTML = `<pre style="padding:24px;color:#f66">QCore failed to start: ${String(e)}</pre>`; });
