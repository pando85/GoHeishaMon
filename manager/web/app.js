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

/* ------------------------------------------------------------- M3: network */

/* The confirmation window is the same widget on /network and /status-free pages
 * that show it, driven only by what the device reports about its own state. The
 * countdown is local: it exists so an operator watching it can tell that the
 * device will undo the change by itself, and when it reaches zero the only honest
 * message is "reload and see". */
let pendingDeadline = 0;
let pendingTimer = null;

function secondsLeft(ms) {
  if (ms === null || ms === undefined) return 0;
  return Math.max(0, Math.ceil(ms / 1000));
}

function renderPending(pending) {
  const card = document.getElementById('pending-card');
  if (!card) return;
  if (pendingTimer) { clearInterval(pendingTimer); pendingTimer = null; }
  pendingDeadline = 0;
  card.hidden = !pending;
  if (!pending) return;
  setText('pending-id', pending.id);
  const hidden = document.getElementById('confirm-id');
  if (hidden) hidden.value = pending.id || '';
  const link = document.getElementById('pending-url');
  if (link && pending.url) {
    // The URL is built by the device from the address its own candidate pins, so
    // it is the one thing on this page the operator cannot get wrong by typing.
    link.href = pending.url;
    link.textContent = pending.address || pending.url;
  }
  pendingDeadline = Date.now() + secondsLeft(pending.remaining_ms) * 1000;
  tickPending();
  pendingTimer = setInterval(tickPending, 1000);
}

function tickPending() {
  const left = secondsLeft(pendingDeadline - Date.now());
  setText('pending-remaining', left);
  if (left === 0) {
    if (pendingTimer) { clearInterval(pendingTimer); pendingTimer = null; }
    note('pending-note', 'The window has closed. The device has restored the previous ' +
      'configuration on its own; reload this page to see what it fell back to.', 'warn');
  }
}

let networkPrefilled = false;

async function loadNetwork() {
  const r = await api('/api/network');
  if (r.status !== 200) { note('network-note', 'Network settings unavailable: ' + errCode(r), 'bad'); return; }
  const d = r.data;

  setText('net-protocol', d.protocol);
  setText('net-ssid', d.ssid ? d.ssid : 'none (wired)');
  setText('net-psk', d.psk_present ? ('stored — ' + d.psk) : 'none');
  setText('net-ip', d.ip);
  setText('net-netmask', d.netmask);
  setText('net-gateway', d.gateway);
  setText('net-dns', d.dns);
  setText('net-hostname', d.hostname);
  setText('configured', d.configured ? 'yes' : 'no (nothing applied yet)');

  const eff = d.effective;
  if (eff) {
    setText('eff-interface', eff.interface);
    setText('eff-address', eff.address);
    setText('eff-state', eff.state);
    setText('eff-carrier', eff.carrier);
    setText('eff-quality', eff.link_quality);
    setText('eff-hostname', eff.hostname);
  } else {
    for (const id of ['eff-interface', 'eff-address', 'eff-state', 'eff-carrier', 'eff-quality', 'eff-hostname']) {
      setText(id, 'not reported');
    }
  }

  // Prefill the editable fields from the stored configuration once, so a page
  // reload cannot type over something the operator is in the middle of editing.
  if (!networkPrefilled) {
    const protocol = document.getElementById('protocol');
    if (protocol && d.protocol) protocol.value = d.protocol;
    setInputIfEmpty('ssid', d.ssid);
    setInputIfEmpty('ip', d.ip);
    setInputIfEmpty('netmask', d.netmask);
    setInputIfEmpty('gateway', d.gateway);
    setInputIfEmpty('dns', d.dns);
    setInputIfEmpty('hostname', d.hostname);
    showStatic();
    networkPrefilled = true;
  }
  renderPending(d.pending);
  const txn = d.txn;
  if (txn && txn.window_open) {
    note('network-note', 'A change is waiting (' + txn.kind + '/' + txn.phase +
      '). Until it is confirmed this configuration is provisional.', 'warn');
  }
}

function setInputIfEmpty(id, value) {
  const el = document.getElementById(id);
  if (el && !el.value && value) el.value = value;
}

function showStatic() {
  const protocol = document.getElementById('protocol');
  const box = document.getElementById('static-fields');
  if (protocol && box) box.hidden = protocol.value !== 'static';
}

function networkFields(form) {
  const out = { protocol: form.protocol.value };
  // Only send what the operator actually wrote, except the addressing mode. An
  // empty passphrase means "keep the stored one", and that is what the field is
  // for; an empty SSID means "I did not touch it" and is left out entirely.
  for (const name of ['ssid', 'ip', 'netmask', 'gateway', 'dns', 'hostname']) {
    const el = form.elements.namedItem(name);
    if (el && el.value) out[name] = el.value;
  }
  const psk = form.elements.namedItem('psk');
  if (psk && psk.value) out.psk = psk.value;
  if (document.getElementById('wifi-remove') && document.getElementById('wifi-remove').checked) {
    // Both halves say clear: turning wireless off is a pair, and an empty value
    // here would mean "keep the stored passphrase", which is the opposite.
    out.ssid = 'clear';
    out.psk = 'clear';
  }
  return out;
}

async function applyNetwork(event) {
  event.preventDefault();
  const form = event.target;
  const fields = networkFields(form);
  note('network-note', 'Applying…', '');
  let r;
  try {
    r = await api('/api/network/apply', { method: 'POST', form: fields });
  } catch (e) {
    note('network-note', 'The device stopped responding during the apply. Check both the new ' +
      'and previous addresses before retrying. Use local recovery if neither responds.', 'warn');
    return;
  }
  const d = r.data || {};
  if (r.status === 200 && d.ok) {
    const left = secondsLeft(d.pending ? d.pending.remaining_ms : 0);
    if (d.pending) {
      note('network-note', 'Applied as a candidate. Open ' + (d.pending.url || 'the new address') +
        ', sign in again, and confirm within about ' + left + ' seconds — otherwise the device ' +
        'puts the old configuration back by itself.', 'warn');
    } else {
      note('network-note', 'Applied and kept (' + d.reason + ').', 'ok');
    }
    if (d.candidate_hostname) setText('eff-hostname', d.candidate_hostname + ' (pending)');
  } else {
    const reason = d.reason || errCode(r);
    if (['no-known-configuration', 'known-file-invalid', 'rollback-unverified'].includes(reason)) {
      note('network-note', 'Network change refused before applying: there is no verified rollback ' +
        'configuration (' + reason + '). Local provisioning is required; this page cannot ' +
        'set up the first network configuration.', 'bad');
    } else if (d.txn && d.txn.phase === 'staged') {
      note('network-note', 'The apply could not be confirmed. The device will retry restoring the ' +
        'previous settings. Use local recovery if access does not return (' + reason + ').', 'warn');
    } else {
      note('network-note', 'Network apply did not complete (' + reason + '). Check the effective ' +
        'settings before retrying.', 'bad');
    }
  }
  await loadNetwork();
}

async function confirmTxn(event) {
  event.preventDefault();
  const form = event.target;
  const id = document.getElementById('confirm-id');
  const kind = form.elements.namedItem('kind');
  const r = await api('/api/txn/confirm', {
    method: 'POST',
    form: { kind: kind ? kind.value : 'network', id: id ? id.value : '' },
  });
  const d = r.data || {};
  if (r.status === 200 && d.ok) {
    note('pending-note', 'Confirmed — this configuration is now the stored one. If the ' +
      'hostname changed, the HTTPS certificate was re-issued for it.', 'ok');
  } else {
    note('pending-note', 'Not confirmed: ' + (d.reason || errCode(r)) +
      '. The device restores the previous configuration when the window closes.', 'bad');
  }
  await loadNetwork();
}

function revertTxn(kind, noteId, reload) {
  return async function (event) {
    event.preventDefault();
    const r = await api('/api/txn/revert', { method: 'POST', form: { kind: kind } });
    const d = r.data || {};
    if (r.status === 200 && d.ok) {
      note(noteId, 'Reverted to the previous configuration (' + d.reason + ').', 'ok');
    } else {
      note(noteId, 'Not reverted: ' + (d.reason || errCode(r)), 'bad');
    }
    if (reload) await reload();
  };
}

/* ------------------------------------------------------------- M3: MQTT */

let mqttPrefilled = false;

async function loadMqtt() {
  const r = await api('/api/mqtt');
  if (r.status !== 200) { note('mqtt-note', 'MQTT settings unavailable: ' + errCode(r), 'bad'); return; }
  const d = r.data;
  setText('mqtt-configured', d.configured ? 'yes' : 'no (the collector publishes nothing)');
  setText('mqtt-host', d.host);
  setText('mqtt-port', d.port);
  setText('mqtt-topic', d.topic_base);
  setText('mqtt-set', d.set_base ? d.set_base : 'none (read-only)');
  setText('mqtt-client', d.client_id);
  setText('mqtt-user', d.username);
  setText('mqtt-password', d.password_present ? ('stored — ' + d.password) : 'none');
  setText('mqtt-tls', d.tls ? 'enabled' : 'disabled');
  setText('mqtt-readonly', d.readonly ? 'read-only (commands refused)' : 'writes allowed');
  setText('mqtt-keepalive', d.keepalive);
  setText('mqtt-ca', d.ca);
  setText('mqtt-clientcert', d.client_cert);
  setText('mqtt-clientkey', d.client_key);

  if (!mqttPrefilled) {
    setInputIfEmpty('host', d.host);
    setInputIfEmpty('port', d.port);
    setInputIfEmpty('topic_base', d.topic_base);
    setInputIfEmpty('set_base', d.set_base);
    setInputIfEmpty('client_id', d.client_id);
    setInputIfEmpty('username', d.username);
    const tls = document.getElementById('tls');
    if (tls) tls.checked = !!d.tls;
    const ro = document.getElementById('readonly');
    if (ro) ro.checked = !!d.readonly;
    mqttPrefilled = true;
  }
  const txn = d.txn;
  if (txn && txn.window_open) {
    note('mqtt-note', 'An MQTT change is open (' + txn.phase + '). MQTT does not gate access, ' +
      'so it is kept unless you revert it.', 'warn');
  }
}

function mqttFormFields(form) {
  const out = {};
  for (const name of ['host', 'port', 'topic_base', 'set_base', 'client_id', 'username', 'keepalive']) {
    const el = form.elements.namedItem(name);
    if (el && el.value) out[name] = el.value;
  }
  const pw = form.elements.namedItem('password');
  if (pw && pw.value) out.password = pw.value;
  if (document.getElementById('ca-remove').checked) out.ca_pem = 'clear';
  out.tls = document.getElementById('tls').checked ? 'true' : 'false';
  out.readonly = document.getElementById('readonly').checked ? 'true' : 'false';
  return out;
}

/* Reads one of the file inputs as text, refusing anything over the manager's own
 * limit before it leaves the browser. The server re-checks size and parses the
 * PEM; this only saves an operator from watching a 413. */
async function pemText(id, limit, label) {
  const el = document.getElementById(id);
  if (!el || !el.files || el.files.length === 0) return null;
  const file = el.files[0];
  if (file.size > limit) {
    throw new Error(label + ' is ' + bytes(file.size) + ', over the ' + bytes(limit) + ' limit');
  }
  return await file.text();
}

const PEM_LIMIT = 16384;

async function applyMqtt(event) {
  event.preventDefault();
  const form = event.target;
  let fields;
  try {
    fields = mqttFormFields(form);
    const ca = await pemText('ca-file', PEM_LIMIT, 'CA certificate');
    if (ca !== null) fields.ca_pem = ca;
    const removePair = document.getElementById('cert-remove').checked;
    const cert = await pemText('cert-file', PEM_LIMIT, 'Client certificate');
    const key = await pemText('key-file', PEM_LIMIT, 'Client key');
    if (removePair) {
      if (cert !== null || key !== null) throw new Error('deselect "remove" if you are uploading new material');
      fields.cert_pem = 'clear';
      fields.key_pem = 'clear';
    } else if ((cert === null) !== (key === null)) {
      // Sent together or not at all: half a pair authenticates nothing, and the
      // device refuses it. Saying so here saves the round trip.
      throw new Error('a client certificate and its key must be chosen together');
    } else if (cert !== null) {
      fields.cert_pem = cert;
      fields.key_pem = key;
    }
  } catch (e) {
    note('pem-note', 'Not applied: ' + e.message, 'bad');
    return;
  }
  note('pem-note', 'Applying…', '');
  const r = await api('/api/mqtt/apply', { method: 'POST', form: fields });
  const d = r.data || {};
  if (r.status === 200 && d.ok) {
    note('mqtt-note', 'Applied (' + d.reason + '). The collector needs a restart to use it.', 'ok');
    note('pem-note', '', '');
  } else {
    note('mqtt-note', 'Nothing was changed: ' + (d.reason || errCode(r)), 'bad');
    note('pem-note', '', '');
  }
  const caFile = document.getElementById('ca-file');
  if (caFile) caFile.value = '';
  const certFile = document.getElementById('cert-file');
  if (certFile) certFile.value = '';
  const keyFile = document.getElementById('key-file');
  if (keyFile) keyFile.value = '';
  await loadMqtt();
}

/* -------------------------------------------------------- M3: recovery, reset */

async function loadRecovery() {
  const r = await api('/api/recovery');
  if (r.status !== 200) { note('recovery-note', 'Recovery state unavailable: ' + errCode(r), 'bad'); return; }
  const d = r.data;
  setText('ap-state', d.ap_active ? ('on — ' + d.ap_state) : d.ap_state);
  setText('ap-reason', d.ap_reason);
  setText('ap-ssid', d.ssid);
  setText('ap-iface', d.iface);
  setText('ap-remaining', d.remaining_ms === null ? 'not running' : (secondsLeft(d.remaining_ms) + 's'));
  setText('ap-witness', d.witnessed
    ? ('yes — ' + (d.gesture || 'unknown gesture') + (d.boot_matches ? ' (this boot)' : ' (older boot, ignored)'))
    : 'no — hold WPS for five seconds');
  setText('cred-state', d.credential_present ? 'one is stored' : 'none yet');
  setText('cred-fingerprint', d.credential_fingerprint);
}

async function rotateCredential(event) {
  event.preventDefault();
  const form = event.target;
  const r = await api('/api/recovery/rotate', {
    method: 'POST',
    form: { confirm: 'ROTATE', password: form.password.value },
  });
  form.reset();
  const d = r.data || {};
  if (r.status === 200 && d.ok) {
    note('recovery-note', 'New recovery credential generated (fingerprint ' + d.credential_fingerprint +
      '). It is on the device only: hand it out with `goheishamon-manager re-enroll --export DIR` on a USB stick, ' +
      'or read it from ' + app_file_path + '. The old one no longer works.', 'ok');
  } else {
    note('recovery-note', 'Not rotated: ' + (d.reason || errCode(r)), 'bad');
  }
  await loadRecovery();
}

const app_file_path = '/etc/gh/manager/recovery-credential';

async function factoryReset(event) {
  event.preventDefault();
  const form = event.target;
  if (!confirm('This destroys the administrator password, every SSH key, the stored Wi-Fi ' +
      'passphrase, broker credentials and the recovery credential. Continue?')) return;
  const r = await api('/api/reset', {
    method: 'POST',
    form: { confirm: form.confirm.value, password: form.password.value },
  });
  form.reset();
  const d = r.data || {};
  if (r.status === 200 && d.ok) {
    note('reset-note', 'Device reset. Every session is gone — enroll a new bundle (or sign in ' +
      'again if you kept a credential).', 'ok');
    await boot();
    return;
  }
  note('reset-note', 'Not reset: ' + (d.reason || errCode(r)), 'bad');
}

async function loadAccess() {
  await loadKeys();
  await loadRecovery();
}

/* ------------------------------------------------------------- navigation */


/* ------------------------------------------------------------- M4: updates */

/* The update page is the only one that moves files, so it needs a request with a raw body and
 * one extra header. Everything else about it is the same: same-origin, cookie session, CSRF
 * header, and textContent for every value that came from the device. */
async function apiRaw(path, method, body, headers) {
  const h = headers || {};
  h[CSRF_HEADER] = csrfToken;
  const res = await fetch(path, { method: method, headers: h, body: body, credentials: 'same-origin', redirect: 'error' });
  let data = null;
  try { data = await res.json(); } catch (e) { data = null; }
  return { status: res.status, data };
}

function bytes(n) {
  if (n === null || n === undefined) return 'unknown';
  if (n < 1024) return n + ' B';
  if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KiB';
  return (n / (1024 * 1024)).toFixed(2) + ' MiB';
}

function hexOf(buffer) {
  const b = new Uint8Array(buffer);
  let out = '';
  for (let i = 0; i < b.length; i += 1) out += (b[i] < 16 ? '0' : '') + b[i].toString(16);
  return out;
}

async function loadUpdate() {
  const r = await api('/api/update');
  if (r.status !== 200) { note('update-note', 'Update state unavailable: ' + errCode(r), 'bad'); return; }
  const d = r.data;

  setText('phase', d.update_phase);
  setText('reason', d.update_reason);
  setText('restores', d.restore_count);
  setText('reconcile', d.reconcile === 'none' || d.reconcile === null ? 'nothing to decide' : d.reconcile + ' (' + d.reconcile_reason + ')');
  setText('ident', d.model + ' / ' + d.target + ' / base ' + d.base_version);
  setText('channel', d.channel);
  setText('known-good', d.known_good_factory ? 'the factory application (nothing committed yet)' : d.known_good_version);
  setText('app-live', d.known_good_factory ? 'factory application' : d.known_good_version);
  setText('pending-version', d.pending_version);
  setText('pending-counter', d.pending_counter);
  setText('pending-size', bytes(d.pending_bytes));
  setText('received', bytes(d.received_bytes) + (d.download_stage ? ' (' + d.download_stage + ')' : ''));
  setText('pending-digest', d.staged_digest);
  setText('source', d.update_source);
  setText('free', bytes(d.stage_free_bytes) + (d.stage_limit_bytes ? ' (capped at ' + bytes(d.stage_limit_bytes) + ')' : ''));
  setText('detail', d.manifest_refusal || d.github_refusal || d.download_reason || 'none');

  const pending = d.update_phase === 'pending';
  const live = d.update_phase === 'probation' || d.update_phase === 'activating';
  const staging = d.update_phase === 'staging' || d.update_phase === 'staged';
  const approve = document.getElementById('approve');
  if (approve) {
    approve.disabled = !pending;
    approve.textContent = pending ? 'Approve and activate (' + (d.pending_version || 'candidate') + ')' : 'Approve and activate';
  }
  const discard = document.getElementById('discard');
  if (discard) discard.disabled = !(pending || staging);
  const check = document.getElementById('check');
  if (check) check.disabled = !d.github_available;
  setText('github-state', d.github_available
    ? 'This device can fetch releases: a trusted clock and a CA bundle were given at startup.'
    : 'Over-the-air fetching is off: ' + d.github_refusal + '. The upload below is the way to update.');
  if (d.release_extra_anchors) {
    setText('detail', (d.manifest_refusal || 'none') + ' — note: ' + d.release_extra_anchors + ' extra signing key(s) adopted at startup');
  }
  if (live) {
    note('update-note', 'The candidate is running and being watched (' + (d.probation_samples || 0) +
      ' healthy samples, ' + Math.ceil((d.probation_remaining_ms || 0) / 1000) + 's left). ' +
      'If the application is not working, restore the known-good one below; otherwise this keeps itself.', 'warn');
  }
  // Bytes arriving and probation sampling are both driven by the server's clock rather than by
  // this page, so the only way to show the truth is to ask again. Polling stops as soon as the
  // machine reaches a state where waiting changes nothing.
  if (staging || live) startUpdatePolling();
  return d;
}

function updateAction(path, okText, noteId) {
  return async function () {
    const el = document.getElementById(noteId);
    if (el) el.textContent = 'Working…';
    const r = await api(path, { method: 'POST' });
    const d = r.data || {};
    if (r.status === 200 && d.ok) {
      note(noteId, okText + ' (' + d.reason + ')', 'ok');
    } else {
      note(noteId, 'Refused: ' + (d.reason || d.error || errCode(r)), 'bad');
    }
    await loadUpdate();
  };
}

async function checkReleases() {
  const r = await api('/api/update/check', { method: 'POST' });
  const d = r.data || {};
  if (r.status === 200 && d.ok) {
    note('update-note', 'Asking the release channel now. This page updates itself as bytes arrive.', 'ok');
  } else {
    note('update-note', 'Not checked: ' + (d.reason || d.error || errCode(r)), 'bad');
  }
  await loadUpdate();
}

async function uploadBundle(event) {
  event.preventDefault();
  const form = event.target;
  const manifest = form.elements.namedItem('manifest-file').files[0];
  const signature = form.elements.namedItem('signature-file').files[0];
  const artifact = form.elements.namedItem('artifact-file').files[0];
  const bar = document.getElementById('upload-progress');
  if (!manifest || !signature || !artifact) {
    note('update-note', 'Pick all three files: the manifest, its .sig, and the artifact the manifest names.', 'bad');
    return;
  }
  if (signature.size !== 64) {
    note('update-note', 'The signature file must be exactly 64 bytes; this one is ' + signature.size + '. ' +
      'Use the binary .sig from the release, not a text checksum list.', 'bad');
    return;
  }
  bar.hidden = false;
  bar.value = 0;
  note('update-note', 'Verifying the manifest…', '');
  try {
    const sigBuf = await signature.arrayBuffer();
    const manBuf = await manifest.arrayBuffer();
    const r = await apiRaw('/api/update/manifest', 'POST', manBuf, {
      'Content-Type': 'application/json',
      'X-GHM-Signature': hexOf(sigBuf),
    });
    const d = r.data || {};
    if (!(r.status === 200 && d.ok)) {
      note('update-note', 'Manifest refused: ' + (d.reason || d.error || errCode(r)) +
        (d.manifest_refusal ? ' (' + d.manifest_refusal + ')' : ''), 'bad');
      return;
    }
    const total = d.pending_bytes;
    const chunk = d.upload_chunk_bytes || 40960;
    const buf = await artifact.arrayBuffer();
    if (buf.byteLength !== total) {
      note('update-note', 'This artifact is ' + buf.byteLength + ' bytes and the signed manifest promises ' +
        total + '. Nothing further was written; discard the candidate if you meant to send a different file.', 'bad');
      return;
    }
    let off = 0;
    while (off < buf.byteLength) {
      const n = Math.min(chunk, buf.byteLength - off);
      const part = buf.slice(off, off + n);
      const u = await apiRaw('/api/update/upload', 'POST', part, {
        'Content-Type': 'application/octet-stream',
        'X-GHM-Offset': String(off),
      });
      const ud = u.data || {};
      if (!(u.status === 200 && ud.ok)) {
        note('update-note', 'Upload stopped at ' + bytes(off) + ': ' + (ud.reason || ud.error || errCode(u)), 'bad');
        await loadUpdate();
        return;
      }
      off += n;
      bar.value = Math.round((off / buf.byteLength) * 100);
    }
    const f = await api('/api/update/upload/finish', { method: 'POST' });
    const fd = f.data || {};
    if (f.status === 200 && fd.ok) {
      note('update-note', 'Staged and hashed: ' + (fd.pending_version || 'candidate') +
        ' matches the signed manifest. Approve it below to activate.', 'ok');
    } else {
      note('update-note', 'Not staged: ' + (fd.reason || errCode(f)) +
        ' — the bytes did not hash to what the manifest promised.', 'bad');
    }
  } catch (e) {
    note('update-note', 'Upload failed: the request did not complete. Nothing was activated.', 'bad');
  }
  await loadUpdate();
}

let updateTimer = null;

function startUpdatePolling() {
  if (updateTimer) return;
  updateTimer = setInterval(async function () {
    const d = await loadUpdate();
    if (!d) return;
    const quiet = d.update_phase !== 'staging' && d.update_phase !== 'probation' && d.update_phase !== 'activating';
    if (quiet && d.update_phase !== 'none') {
      clearInterval(updateTimer);
      updateTimer = null;
    }
  }, 1000);
}

const PAGE_LOADERS = { status: loadStatus, access: loadAccess, network: loadNetwork, mqtt: loadMqtt, update: loadUpdate };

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
  if (refresh) refresh.addEventListener('click', function () { loadStatus(); });
  const cert = document.getElementById('export-cert');
  if (cert) cert.addEventListener('click', exportCert);
  const apply = document.getElementById('apply-keys-form');
  if (apply) apply.addEventListener('submit', postOp('/api/keys/apply', 'keys-note', 'Key file installed for the SSH server.'));
  const sshStart = document.getElementById('ssh-start-form');
  if (sshStart) sshStart.addEventListener('submit', postOp('/api/ssh/start', 'keys-note', 'SSH server started (key-only).'));
  const sshStop = document.getElementById('ssh-stop-form');
  if (sshStop) sshStop.addEventListener('submit', postOp('/api/ssh/stop', 'keys-note', 'SSH server stopped.'));

  // M3
  const protocol = document.getElementById('protocol');
  if (protocol) protocol.addEventListener('change', showStatic);
  const networkForm = document.getElementById('network-form');
  if (networkForm) networkForm.addEventListener('submit', applyNetwork);
  const confirmForm = document.getElementById('confirm-form');
  if (confirmForm) confirmForm.addEventListener('submit', confirmTxn);
  const revertNetwork = document.getElementById('revert-network-form');
  if (revertNetwork) revertNetwork.addEventListener('submit', revertTxn('network', 'pending-note', loadNetwork));
  const revertMqtt = document.getElementById('revert-mqtt-form');
  if (revertMqtt) revertMqtt.addEventListener('submit', revertTxn('mqtt', 'revert-note', loadMqtt));
  const mqttForm = document.getElementById('mqtt-form');
  if (mqttForm) mqttForm.addEventListener('submit', applyMqtt);
  const apStop = document.getElementById('ap-stop-form');
  if (apStop) apStop.addEventListener('submit', postOp('/api/recovery/stop', 'recovery-note', 'Recovery access point stopped.'));
  const rotate = document.getElementById('cred-rotate-form');
  if (rotate) rotate.addEventListener('submit', rotateCredential);
  const reset = document.getElementById('reset-form');
  if (reset) reset.addEventListener('submit', factoryReset);

  // M4
  const uploadForm = document.getElementById('upload-form');
  if (uploadForm) uploadForm.addEventListener('submit', uploadBundle);
  const approve = document.getElementById('approve');
  if (approve) approve.addEventListener('click', function () {
    if (!confirm('This replaces the running application and restarts it. The manager keeps the ' +
        'previous binary and puts it back on its own if the new one does not work. Continue?')) return;
    updateAction('/api/update/approve', 'Activated; watching the application now', 'update-note')();
    startUpdatePolling();
  });
  const updDiscard = document.getElementById('discard');
  if (updDiscard) updDiscard.addEventListener('click', updateAction('/api/update/discard', 'Candidate thrown away', 'update-note'));
  const check = document.getElementById('check');
  if (check) check.addEventListener('click', function () { checkReleases(); startUpdatePolling(); });
  const restoreForm = document.getElementById('restore-form');
  if (restoreForm) restoreForm.addEventListener('submit', function (event) {
    event.preventDefault();
    if (!confirm('Put the factory application back? Anything the current release changed in its own ' +
        'configuration stays, but the running binary is replaced and restarted.')) return;
    updateAction('/api/update/restore', 'Factory application restored', 'restore-note')();
  });
  boot();
});

