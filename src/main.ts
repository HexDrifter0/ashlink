import '@fontsource-variable/archivo/wdth.css';
import '@fontsource/ibm-plex-mono/400.css';
import './style.css';

import { ApiError, ackFile, createUpload, fetchChunk, fetchMeta, openFile, revokeFile, uploadChunk } from './api';
import { startStory } from './story';
import { Assembler, DecryptError, buildLink, claimToken, createOpener, createSealer, newFileId, newLinkKey, parseHead, parseLink } from './crypto';
import { dict, detectLang, type Lang, type Strings } from './i18n';
import { BIG_FILE_MAX_EXPIRY, EXPIRY_OPTIONS, LONG_EXPIRY_MAX_FILE, MAX_FILE_BYTES, type ExpirySeconds } from './shared';

// ---------------------------------------------------------------- tiny DOM helper

type Child = Node | string | null | false | undefined;

function h<K extends keyof HTMLElementTagNameMap>(
  tag: K,
  props: Record<string, string | boolean | ((e: Event) => void)> = {},
  ...children: Child[]
): HTMLElementTagNameMap[K] {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props)) {
    if (typeof v === 'function') el.addEventListener(k.replace(/^on/, ''), v);
    else if (v === true) el.setAttribute(k, '');
    else if (v !== false) el.setAttribute(k, v);
  }
  for (const c of children) if (c) el.append(c);
  return el;
}

const reduceMotion = window.matchMedia('(prefers-reduced-motion: reduce)');

function formatBytes(n: number): string {
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(0)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}

// ---------------------------------------------------------------- state

let lang: Lang = detectLang();
let t: Strings = dict[lang];
const panel = document.getElementById('panel') as HTMLElement;
const status = document.getElementById('status') as HTMLElement;

function announce(text: string): void {
  status.textContent = text;
}

function errorText(err: unknown): string {
  if (err instanceof DecryptError) return t.wrongPw;
  if (err instanceof ApiError) {
    switch (err.code) {
      case 'not_found':
        return t.notFound;
      case 'burned':
        return t.burned;
      case 'rate_limited':
        return t.rateLimited;
      case 'storage_full':
        return t.storageFull;
      case 'daily_cap':
        return t.dailyCap;
      case 'too_large':
        return t.tooBig;
      case 'not_ready':
        return t.notReady;
    }
  }
  return t.generic;
}

function progressBar(label: string): { el: HTMLElement; set(f: number, label?: string): void } {
  const fill = h('span', { class: 'bar-fill' });
  const text = h('span', { class: 'bar-label' }, label);
  const bar = h('div', { class: 'bar', role: 'progressbar', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': '0' }, fill);
  const el = h('div', { class: 'progress' }, text, bar);
  return {
    el,
    set(f, newLabel) {
      const pct = Math.round(Math.min(1, Math.max(0, f)) * 100);
      fill.style.transform = `scaleX(${pct / 100})`;
      bar.setAttribute('aria-valuenow', String(pct));
      if (newLabel) text.textContent = newLabel;
    },
  };
}

function render(...nodes: Child[]): void {
  panel.replaceChildren(...(nodes.filter(Boolean) as Node[]));
}

// ---------------------------------------------------------------- send flow

interface SendOptions {
  file: File | null;
  expires: ExpirySeconds;
  burn: boolean;
  usePassword: boolean;
}

const sendState: SendOptions = { file: null, expires: 86400, burn: true, usePassword: false };

function sendView(): void {
  const input = h('input', { type: 'file', id: 'file', class: 'visually-hidden' });
  const fileLine = h('p', { class: 'file-line', 'aria-live': 'polite' });
  const error = h('p', { class: 'error', role: 'alert' });
  const sendBtn = h('button', { class: 'cta', type: 'submit', disabled: true }, t.send);

  const pick = (file: File | undefined) => {
    error.textContent = '';
    if (!file) return;
    if (file.size > MAX_FILE_BYTES) {
      sendState.file = null;
      sendBtn.disabled = true;
      fileLine.textContent = '';
      error.textContent = t.tooBig;
      return;
    }
    sendState.file = file;
    const big = file.size > LONG_EXPIRY_MAX_FILE;
    for (const r of form.querySelectorAll<HTMLInputElement>('input[name=expires]')) {
      r.disabled = big && Number(r.value) > BIG_FILE_MAX_EXPIRY;
      if (r.disabled && r.checked) {
        const day = form.querySelector<HTMLInputElement>(`#exp-${BIG_FILE_MAX_EXPIRY}`);
        if (day) day.checked = true;
        sendState.expires = BIG_FILE_MAX_EXPIRY;
      }
    }
    bigNote.hidden = !big;
    fileLine.replaceChildren(h('span', { class: 'mono' }, file.name), h('span', { class: 'muted' }, ` · ${formatBytes(file.size)}`));
    drop.classList.add('has-file');
    sendBtn.disabled = false;
  };

  input.addEventListener('change', () => pick(input.files?.[0]));

  const drop = h(
    'label',
    { class: 'drop', for: 'file' },
    h('span', { class: 'drop-main' }, t.drop),
    h('span', { class: 'drop-sub' }, `${t.dropOr} `, h('u', {}, t.choose), ` · ${t.limit}`),
  );
  for (const ev of ['dragenter', 'dragover']) {
    drop.addEventListener(ev, (e) => {
      e.preventDefault();
      drop.classList.add('over');
    });
  }
  for (const ev of ['dragleave', 'drop']) drop.addEventListener(ev, () => drop.classList.remove('over'));
  drop.addEventListener('drop', (e) => {
    e.preventDefault();
    pick((e as DragEvent).dataTransfer?.files[0]);
  });

  const expiryGroup = h(
    'fieldset',
    { class: 'segmented' },
    h('legend', {}, t.expires),
    ...EXPIRY_OPTIONS.map((sec) => {
      const id = `exp-${sec}`;
      const radio = h('input', { type: 'radio', name: 'expires', id, value: String(sec), checked: sendState.expires === sec });
      radio.addEventListener('change', () => (sendState.expires = sec));
      return h('span', {}, radio, h('label', { for: id }, t[`e${sec}` as keyof Strings]));
    }),
  );

  const bigNote = h('p', { class: 'hint', hidden: true }, t.bigFileExpiry);

  const burnBox = h('input', { type: 'checkbox', id: 'burn', class: 'switch', checked: sendState.burn });
  const burnRow = h(
    'div',
    { class: `option burn ${sendState.burn ? 'on' : ''}` },
    burnBox,
    h('label', { for: 'burn' }, h('strong', {}, t.burn), h('span', { class: 'hint' }, t.burnHint)),
  );
  burnBox.addEventListener('change', () => {
    sendState.burn = burnBox.checked;
    burnRow.classList.toggle('on', burnBox.checked);
  });

  const pw = h('input', {
    type: 'password',
    id: 'pw',
    class: 'text',
    placeholder: t.pwPlaceholder,
    autocomplete: 'new-password',
    maxlength: '256',
    hidden: !sendState.usePassword,
  });
  const pwBox = h('input', { type: 'checkbox', id: 'usepw', class: 'switch', checked: sendState.usePassword });
  pwBox.addEventListener('change', () => {
    sendState.usePassword = pwBox.checked;
    pw.hidden = !pwBox.checked;
    if (pwBox.checked) pw.focus();
  });
  const pwRow = h(
    'div',
    { class: 'option' },
    pwBox,
    h('label', { for: 'usepw' }, h('strong', {}, t.pwToggle), h('span', { class: 'hint' }, t.pwHint)),
  );

  const form = h(
    'form',
    { class: 'send', novalidate: true },
    input,
    drop,
    fileLine,
    h('div', { class: 'options' }, expiryGroup, bigNote, burnRow, pwRow, pw),
    error,
    sendBtn,
  );

  form.addEventListener('submit', (e) => {
    e.preventDefault();
    const file = sendState.file;
    if (!file) return;
    const password = sendState.usePassword ? pw.value : '';
    if (sendState.usePassword && !password) {
      pw.focus();
      return;
    }
    void runUpload(file, password);
  });

  render(form);
  if (sendState.file) pick(sendState.file);
}

async function runUpload(file: File, password: string): Promise<void> {
  const bar = progressBar(t.encrypting);
  render(h('div', { class: 'working' }, h('p', { class: 'file-line' }, h('span', { class: 'mono' }, file.name)), bar.el));
  announce(t.encrypting);

  let started: { id: string; deleteToken: string } | null = null;
  try {
    const id = newFileId();
    const key = newLinkKey();
    // Streams the file: each chunk is read, encrypted and uploaded on its own,
    // so a phone never holds the whole file in memory.
    const sealer = await createSealer(
      { name: file.name, type: file.type, size: file.size, read: async (a, b) => new Uint8Array(await file.slice(a, b).arrayBuffer()) },
      id,
      key,
      password || undefined,
    );
    const res = await createUpload(id, {
      expires: sendState.expires,
      burn: sendState.burn,
      claim: await claimToken(key, sealer.salt, password || undefined),
      salt: sealer.salt,
      chunks: sealer.chunks,
      bytes: sealer.cipherBytes,
    });
    started = { id, deleteToken: res.deleteToken };
    for (let i = 0; i < sealer.chunks; i++) {
      bar.set(i / sealer.chunks, sealer.chunks > 1 ? `${t.uploading} · ${i + 1}/${sealer.chunks}` : t.uploading);
      const chunk = await sealer.seal(i);
      await uploadChunk(id, i, res.deleteToken, chunk, (f) => bar.set((i + f) / sealer.chunks));
    }
    started = null;
    doneView(buildLink(location.origin, id, key, Boolean(password)), res.id, res.deleteToken, res.expiresAt, res.burn);
  } catch (err) {
    if (started) void revokeFile(started.id, started.deleteToken).catch(() => undefined); // don't leave half a file behind
    const msg = errorText(err);
    sendView();
    const errEl = panel.querySelector('.error');
    if (errEl) errEl.textContent = msg;
    announce(msg);
  }
}

function doneView(link: string, id: string, deleteToken: string, expiresAt: number, burn: boolean): void {
  sendState.file = null;
  const field = h('input', { class: 'text mono link', readonly: true, value: link, 'aria-label': t.ready });
  const copyBtn = h('button', { class: 'cta', type: 'button' }, t.copy);
  copyBtn.addEventListener('click', async () => {
    try {
      await navigator.clipboard.writeText(link);
    } catch {
      field.select();
      document.execCommand('copy');
    }
    copyBtn.textContent = t.copied;
    announce(t.copied);
    setTimeout(() => (copyBtn.textContent = t.copy), 1800);
  });
  field.addEventListener('focus', () => field.select());

  const note = h('p', { class: 'hint' }, t.readyHint);
  const revokeBtn = h('button', { class: 'ghost', type: 'button' }, t.revoke);
  revokeBtn.addEventListener('click', async () => {
    revokeBtn.disabled = true;
    try {
      await revokeFile(id, deleteToken);
      field.value = '';
      field.disabled = true;
      copyBtn.disabled = true;
      note.textContent = t.revoked;
      announce(t.revoked);
      await ashBurst(panel.querySelector('.result') as HTMLElement);
    } catch (err) {
      note.textContent = errorText(err);
      revokeBtn.disabled = false;
    }
  });
  const another = h('button', { class: 'ghost', type: 'button' }, t.another);
  another.addEventListener('click', () => sendView());

  const when = new Date(expiresAt * 1000).toLocaleString(lang === 'es' ? 'es-ES' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' });
  render(
    h(
      'div',
      { class: 'result' },
      h('h2', {}, t.ready),
      h('div', { class: 'link-row' }, field, copyBtn),
      h('p', { class: 'facts' }, `${t.expiresAt} ${when}`, burn ? h('span', { class: 'ember-text' }, ` · ${t.burnOn}`) : null),
      note,
      h('div', { class: 'row' }, revokeBtn, another),
    ),
  );
  announce(t.ready);
  copyBtn.focus();
}

// ---------------------------------------------------------------- receive flow

async function receiveView(): Promise<void> {
  const link = parseLink(location.pathname, location.hash);
  if (!link) {
    render(h('p', { class: 'error big' }, t.badLink), homeButton());
    return;
  }

  render(h('p', { class: 'muted' }, '…'));
  let info;
  try {
    info = await fetchMeta(link.id);
  } catch (err) {
    render(h('p', { class: 'error big' }, errorText(err)), homeButton());
    return;
  }

  const pw = h('input', {
    type: 'password',
    class: 'text',
    placeholder: t.pwPlaceholder,
    autocomplete: 'off',
    'aria-label': t.pwPlaceholder,
  });
  const error = h('p', { class: 'error', role: 'alert' });
  const openBtn = h('button', { class: 'cta', type: 'submit' }, t.open);
  const when = new Date(info.expiresAt * 1000).toLocaleString(lang === 'es' ? 'es-ES' : 'en-GB', { dateStyle: 'medium', timeStyle: 'short' });

  const form = h(
    'form',
    { class: 'receive', novalidate: true },
    h('h2', {}, t.incoming),
    h('p', { class: 'facts' }, `${t.incomingSize} ~${formatBytes(info.size)} · ${t.expiresAt} ${when}`),
    info.burn ? h('p', { class: 'ember-text' }, t.incomingBurn) : null,
    link.hasPassword ? h('p', {}, t.needPw) : null,
    link.hasPassword ? pw : null,
    error,
    openBtn,
  );
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    if (link.hasPassword && !pw.value) {
      pw.focus();
      return;
    }
    void runDownload(link.id, link.key, link.hasPassword ? pw.value : undefined, info, form, error, openBtn);
  });
  render(form);
  (link.hasPassword ? pw : openBtn).focus();
}

// The claim depends on the password, so a wrong password is refused by the
// server before anything is opened or burned, and can simply be retried.

async function runDownload(
  id: string,
  key: string,
  password: string | undefined,
  info: { salt: string; chunks: number; burn: boolean },
  form: HTMLFormElement,
  error: HTMLElement,
  btn: HTMLButtonElement,
): Promise<void> {
  btn.disabled = true;
  error.textContent = '';
  const bar = progressBar(t.downloading);
  form.append(bar.el);
  try {
    announce(t.downloading);
    const claim = await claimToken(key, info.salt, password);
    let opened;
    try {
      opened = await openFile(id, claim);
    } catch (err) {
      // The file exists (meta answered), so a refused claim means a wrong password.
      if (password && err instanceof ApiError && err.code === 'not_found') throw new DecryptError('Wrong password');
      throw err;
    }
    const auth = { ticket: opened.ticket, claim };
    const chunks = opened.chunks;
    const opener = await createOpener(id, key, info.salt, chunks, password);
    const plain0 = await opener.open(0, await fetchChunk(id, 0, auth, (f) => bar.set(f / chunks)));
    const head = parseHead(plain0, chunks);
    const asm = new Assembler(head);
    asm.push(plain0);
    // Decrypted pieces go into Blobs as they arrive; the browser can page them out.
    const parts: Blob[] = asm.parts.splice(0).map((p) => new Blob([p]));
    for (let i = 1; i < chunks; i++) {
      bar.set(i / chunks, `${t.downloading} · ${i + 1}/${chunks}`);
      const wire = await fetchChunk(id, i, auth, (f) => bar.set((i + f) / chunks));
      asm.push(await opener.open(i, wire));
      parts.push(...asm.parts.splice(0).map((p) => new Blob([p])));
    }
    if (!asm.done) throw new DecryptError('Damaged file');
    // Every chunk decrypted: only now does a burn link get wiped.
    if (auth.ticket) await ackFile(id, auth.ticket).catch(() => undefined);
    bar.set(1, t.decrypting);
    history.replaceState(null, '', `/f/${id}`); // drop the key from the address bar
    savedView({ name: head.name, type: head.type, size: head.size, parts }, info.burn);
  } catch (err) {
    bar.el.remove();
    error.textContent = errorText(err);
    announce(error.textContent);
    btn.disabled = err instanceof ApiError;
  }
}

const PREVIEWABLE = new Set(['image/png', 'image/jpeg', 'image/gif', 'image/webp']);

function savedView(file: { name: string; type: string; size: number; parts: Blob[] }, burned: boolean): void {
  // Always hand the browser an opaque download, never something it might render.
  const url = URL.createObjectURL(new Blob(file.parts, { type: 'application/octet-stream' }));
  const save = () => {
    const a = h('a', { href: url, download: file.name });
    document.body.append(a);
    a.click();
    a.remove();
  };
  const preview = PREVIEWABLE.has(file.type) && file.size < 15 * 1024 * 1024
    ? h('img', { class: 'preview', alt: file.name, src: URL.createObjectURL(new Blob(file.parts, { type: file.type })) })
    : null;
  const again = h('button', { class: 'ghost', type: 'button' }, t.saveAgain);
  again.addEventListener('click', save);

  const card = h(
    'div',
    { class: 'result' },
    h('h2', {}, t.saved),
    h('p', { class: 'file-line' }, h('span', { class: 'mono' }, file.name), h('span', { class: 'muted' }, ` · ${formatBytes(file.size)}`)),
    preview,
    burned ? h('p', { class: 'ember-text' }, t.burnedNow) : null,
    h('div', { class: 'row' }, again, homeButton()),
  );
  render(card);
  announce(t.saved);
  save();
  if (burned) void ashBurst(card);
}

function homeButton(): HTMLElement {
  return h('a', { class: 'ghost button', href: '/' }, t.another);
}

// ---------------------------------------------------------------- burn effect

function ashBurst(target: HTMLElement | null): Promise<void> {
  if (!target || reduceMotion.matches) return Promise.resolve();
  const layer = h('div', { class: 'embers', 'aria-hidden': 'true' });
  for (let i = 0; i < 22; i++) {
    const s = h('span');
    s.style.left = `${Math.random() * 100}%`;
    s.style.animationDelay = `${Math.random() * 600}ms`;
    s.style.setProperty('--drift', `${(Math.random() - 0.5) * 80}px`);
    layer.append(s);
  }
  target.append(layer);
  target.classList.add('scorch');
  return new Promise((resolve) =>
    setTimeout(() => {
      layer.remove();
      resolve();
    }, 2200),
  );
}

// ---------------------------------------------------------------- chrome

function applyStatic(): void {
  document.documentElement.lang = lang;
  for (const el of document.querySelectorAll<HTMLElement>('[data-t]')) {
    el.textContent = t[el.dataset.t as keyof Strings];
  }
}

function route(): void {
  const receiving = location.pathname.startsWith('/f/');
  document.documentElement.classList.toggle('receiving', receiving);
  if (receiving) void receiveView();
  else sendView();
}

document.getElementById('lang')?.addEventListener('click', () => {
  lang = lang === 'en' ? 'es' : 'en';
  localStorage.setItem('ashlink.lang', lang);
  t = dict[lang];
  applyStatic();
  // Only redraw the idle screens, never a finished upload or download.
  if (!panel.querySelector('.result, .working, .progress')) route();
});

applyStatic();
if (!location.pathname.startsWith('/f/')) startStory();
if (!window.crypto?.subtle) render(h('p', { class: 'error big' }, t.noCrypto));
else route();
