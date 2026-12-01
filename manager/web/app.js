/* Shared manager UI logic.
 *
 * Deliberate constraints:
 *   - no framework, no build step, no external assets (CSP allows only 'self')
 *   - never innerHTML: every value from the API is inserted with textContent,
 *     so a log line or key comment cannot become markup
 *   - the CSRF token is read from /api/session (JSON), never from a cookie
 *   - every request is same-origin, and failures show a fixed message plus the
 *     server's own error code (which is always one of our own strings)
 */
'use strict';

const CSRF_HEADER = 'X-GHM-CSRF';
let csrfToken = '';

async function api(path, opts) {
  const options = opts || {};
  const headers = {};
  if (options.method && options.method !== 'GET') headers[CSRF_HEADER] = csrfToken;
  const res = await fetch(path, {
    method: options.method || 'GET',
    headers,
    body: options.form ? new URLSearchParams(options.form) : undefined,
    credentials: 'same-origin',
    redirect: 'error',
  });
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  return { status: res.status, data };
}

function setText(id, value) {
  const el = document.getElementById(id);
  if (el) el.textContent = (value === null || value === undefined || value === '') ? 'unknown' : String(value);
}

function setClass(id, cls) {
  const el = document.getElementById(id);
  if (el) el.className = cls;
}

function note(id, text, kind) {
  const el = document.getElementById(id);
  if (!el) return;
  el.textContent = text;
  el.className = 'msg ' + (kind || '');
}

async function boot() {
  const s = await api('/api/session');
  if (s.status !== 200) { note('session-note', 'Manager API unavailable', 'bad'); return; }
  const session = s.data;
  csrfToken = session.csrf || '';
  setText('who', session.authenticated ? 'signed in' : 'not signed in');
  setText('version', session.manager_version);

  const login = document.getElementById('login');
  const panel = document.getElementById('panel');
  if (login) login.hidden = session.authenticated;
  if (panel) panel.hidden = !session.authenticated;

  if (!session.enrolled) {
    note('session-note', 'This device is not enrolled yet: no administrator credential exists. ' +
      'Write an enrollment bundle and run `goheishamon-manager enroll --bundle <path>` on the device.', 'warn');
  } else if (!session.authenticated) {
    note('session-note', 'Sign in with the administrator password from the enrollment bundle.', '');
  } else {
    note('session-note', '', '');
  }

  if (session.authenticated && typeof PAGE_LOADERS[document.body.dataset.page] === 'function') {
    await PAGE_LOADERS[document.body.dataset.page]();
  }
}

async function doLogin(event) {
  event.preventDefault();
  const form = event.target;
  const password = form.password.value;
  if (!password) return;
  note('login-note', 'Signing in…', '');
  const r = await api('/api/login', { method: 'POST', form: { password } });
  form.password.value = '';
  if (r.status === 200 && r.data && r.data.ok) {
    // The session was rotated by the login, and with it the CSRF token: use the
    // one this response handed back rather than the pre-login value.
    if (r.data.csrf) csrfToken = r.data.csrf;
    note('login-note', '', '');
    await boot();
    return;
  }
  const code = r.data && r.data.error ? r.data.error : ('http-' + r.status);
  const wait = r.data && r.data.retry_after_sec ? (' (retry in ' + r.data.retry_after_sec + 's)') : '';
  note('login-note', 'Sign-in failed: ' + code + wait, 'bad');
}

async function doLogout(event) {
  event.preventDefault();
  await api('/api/logout', { method: 'POST', form: {} });
  await boot();
}

/// Fixed operations that go through the privileged helper: no arguments, and the
/// note element is chosen per page so the result lands next to its control.
function postOp(path, noteId, okText) {
  return async function (event) {
    event.preventDefault();
    const r = await api(path, { method: 'POST', form: {} });
    note(noteId, r.status === 200 ? okText : ('Refused: ' + errCode(r)), r.status === 200 ? 'ok' : 'bad');
  };
}

/* ------------------------------------------------------------------ status */

async function loadStatus() {
  const r = await api('/api/status');
  if (r.status !== 200) { note('status-note', 'Status unavailable: ' + r.status, 'bad'); return; }
  const d = r.data;
  setText('device-id', d.device_id);
  setText('manager-version', d.manager_version);
  setText('base-version', d.base_version);
  setText('cert-sha256', d.cert_sha256);
  setText('entropy', d.entropy_bits);
  setText('uptime', d.uptime_sec === null ? 'unknown' : formatUptime(d.uptime_sec));
  setText('daemon', d.daemon_running ? ('running (pid ' + d.daemon_pid + ')') : 'NOT RUNNING');
  setClass('daemon', d.daemon_running ? 'ok' : 'bad');
  setText('mem', d.mem_total_kb === null ? 'unknown' :
    (d.mem_available_kb === null ? (d.mem_total_kb + ' kB total') :
      (kB(d.mem_available_kb) + ' available of ' + kB(d.mem_total_kb))));
  setText('flash', formatFlash(d));
  setText('enrolled', d.enrolled ? 'yes' : 'no');

  const log = document.getElementById('log');
  if (log) {
    log.textContent = '';
    const lines = (d.log || '').split('\n').filter(function (l) { return l.length > 0; });
    if (lines.length === 0) {
      const empty = document.createElement('li');
      empty.textContent = '(no log lines available)';
      log.appendChild(empty);
    }
    for (const line of lines) {
      const li = document.createElement('li');
      li.textContent = line;
      log.appendChild(li);
    }
  }
  note('status-note', d.log_lines_dropped > 0
    ? ('Older log lines were dropped: ' + d.log_lines_dropped + ' not shown.')
    : 'Log tail is redacted before display.', '');
}

function formatFlash(d) {
  if (d.flash_total_bytes === null && d.overlay_free_bytes === null) return 'unknown';
  const parts = [];
  if (d.flash_total_bytes !== null) parts.push('MTD total ' + bytes(d.flash_total_bytes));
  if (d.overlay_free_bytes !== null) parts.push('overlay free ' + bytes(d.overlay_free_bytes) +
    (d.overlay_total_bytes ? ' of ' + bytes(d.overlay_total_bytes) : ''));
  return parts.join(', ');
}

function bytes(n) {
  if (n === null || n === undefined) return 'unknown';
  if (n < 1024) return n + ' B';
  if (n < 1048576) return (n / 1024).toFixed(0) + ' KiB';
  return (n / 1048576).toFixed(1) + ' MiB';
}

function kB(k) {
  return k >= 1024 ? (k / 1024).toFixed(1) + ' MiB' : k + ' KiB';
}

function formatUptime(sec) {
  const d = Math.floor(sec / 86400);
  const h = Math.floor((sec % 86400) / 3600);
  const m = Math.floor((sec % 3600) / 60);
  return (d > 0 ? d + 'd ' : '') + h + 'h ' + m + 'm';
}

async function doRestartApp(event) {
  event.preventDefault();
  if (!confirm('Restart the GoHeishaMon collector?')) return;
  const r = await api('/api/restart-app', { method: 'POST', form: {} });
  note('ops-note', r.status === 200 ? 'Collector restart requested.' : ('Refused: ' + errCode(r)), r.status === 200 ? 'ok' : 'bad');
}

async function doReboot(event) {
  event.preventDefault();
  if (!confirm('Reboot the cellular module?')) return;
  const r = await api('/api/reboot', { method: 'POST', form: {} });
  note('ops-note', r.status === 200 ? 'Reboot requested.' : ('Refused: ' + errCode(r)), r.status === 200 ? 'ok' : 'bad');
}

function errCode(r) {
  return (r.data && r.data.error) ? r.data.error : ('http-' + r.status);
}

/* ------------------------------------------------------------------ access */

async function loadKeys() {
  const r = await api('/api/keys');
  const list = document.getElementById('keys');
  if (!list) return;
  list.textContent = '';
  if (r.status !== 200) { note('keys-note', 'Key list unavailable: ' + r.status, 'bad'); return; }
  const keys = (r.data && r.data.keys) || [];
  if (keys.length === 0) {
    const li = document.createElement('li');
    li.textContent = 'No SSH keys authorized. Recovery access requires at least one.';
    list.appendChild(li);
  }
  for (const k of keys) {
    const li = document.createElement('li');
    const algo = document.createElement('span');
    algo.className = 'key-algo';
    algo.textContent = (k.line || '').split(' ')[0] || 'key';
    const comment = document.createElement('span');
    comment.className = 'key-comment';
    comment.textContent = k.comment || '(no comment)';
    const button = document.createElement('button');
    button.type = 'button';
    button.textContent = 'Remove';
    button.addEventListener('click', async function () {
      const res = await api('/api/keys/remove', { method: 'POST', form: { key: k.line } });
      note('keys-note', res.status === 200 ? 'Key removed.' : ('Refused: ' + errCode(res)),
        res.status === 200 ? 'ok' : 'bad');
      if (res.status === 200) await loadKeys();
    });
    li.appendChild(algo);
    li.appendChild(comment);
    li.appendChild(button);
    list.appendChild(li);
  }
}

async function addKey(event) {
  event.preventDefault();
  const form = event.target;
  const line = form.key.value.trim();
  if (!line) return;
  const r = await api('/api/keys/add', { method: 'POST', form: { key: line } });
  note('keys-note', r.status === 200 ? 'Key added.' : ('Refused: ' + errCode(r)), r.status === 200 ? 'ok' : 'bad');
  if (r.status === 200) { form.reset(); await loadKeys(); }
}

async function changePassword(event) {
  event.preventDefault();
  const form = event.target;
  const r = await api('/api/password', {
    method: 'POST',
    form: {
      current_password: form.current_password.value,
      new_password: form.new_password.value,
      confirm_password: form.confirm_password.value,
    },
  });
  form.reset();
  if (r.status === 200) {
    note('password-note', 'Password changed. All sessions were invalidated, including this one: sign in again.', 'ok');
    await boot();
    return;
  }
  note('password-note', 'Not changed: ' + errCode(r), 'bad');
}

async function exportCert() {
  window.location.assign('/api/cert');
}

/* ------------------------------------------------------------- navigation */

const PAGE_LOADERS = { status: loadStatus, access: loadKeys };

document.addEventListener('DOMContentLoaded', function () {
  const loginForm = document.getElementById('login-form');
  if (loginForm) loginForm.addEventListener('submit', doLogin);
  const logoutForm = document.getElementById('logout-form');
  if (logoutForm) logoutForm.addEventListener('submit', doLogout);
  const restartForm = document.getElementById('restart-app-form');
  if (restartForm) restartForm.addEventListener('submit', doRestartApp);
  const rebootForm = document.getElementById('reboot-form');
  if (rebootForm) rebootForm.addEventListener('submit', doReboot);
  const keyForm = document.getElementById('add-key-form');
  if (keyForm) keyForm.addEventListener('submit', addKey);
  const passwordForm = document.getElementById('password-form');
  if (passwordForm) passwordForm.addEventListener('submit', changePassword);
  const refresh = document.getElementById('refresh');
  if (refresh) refresh.addEventListener('click', loadStatus);
  const cert = document.getElementById('export-cert');
  if (cert) cert.addEventListener('click', exportCert);
  const apply = document.getElementById('apply-keys-form');
  if (apply) apply.addEventListener('submit', postOp('/api/keys/apply', 'keys-note', 'Key file installed for the SSH server.'));
  const sshStart = document.getElementById('ssh-start-form');
  if (sshStart) sshStart.addEventListener('submit', postOp('/api/ssh/start', 'keys-note', 'SSH server started (key-only).'));
  const sshStop = document.getElementById('ssh-stop-form');
  if (sshStop) sshStop.addEventListener('submit', postOp('/api/ssh/stop', 'keys-note', 'SSH server stopped.'));
  boot();
});
