/* GoHeishaMon manager. API data enters the DOM only via textContent; POSTs carry X-GHM-CSRF. */
'use strict';
const theme = (t) => {
	t = t === 'light' || t === 'dark' ? t : '';
	const h = document.documentElement;
	if (t) h.dataset.theme = t; else delete h.dataset.theme;
	try { localStorage.setItem('ghm-theme', t); } catch (e) { }
	return t;
};
let themeNow = '';
try { themeNow = localStorage.getItem('ghm-theme'); } catch (e) { }
themeNow = theme(themeNow);
const CSRF_HEADER = 'X-GHM-CSRF';
const PEM_LIMIT = 16384;
const NA = {};
let csrfToken = '';
let authed = false;
let page = '';
let C = {};
const $ = (id) => document.getElementById(id);
const $$ = (sel) => document.querySelectorAll(sel);
let queue = Promise.resolve();
const inflight = {};
function send(path, init) {
	const run = () => fetch(path, Object.assign({ credentials: 'same-origin', redirect: 'error' }, init))
		.then(async (res) => {
			let data = null;
			try { data = await res.json(); } catch (e) { data = null; }
			return { status: res.status, data };
		}, () => ({ status: 0, data: null }));
	const p = queue.then(run);
	queue = p;
	return p;
}
function seen(path, r, get) {
	if (get && r.status === 200 && r.data) C[path] = r.data;
	if (r.status === 401 && authed && path !== '/api/login') signedOut('Your session ended. Sign in again.', 'warn');
	return r;
}
function api(path) {
	if (!inflight[path]) {
		inflight[path] = send(path, { method: 'GET' }).then((r) => { delete inflight[path]; return seen(path, r, true); });
	}
	return inflight[path];
}
async function post(path, body, headers) {
	const h = Object.assign({}, headers);
	h[CSRF_HEADER] = csrfToken;
	if (body && !(body instanceof ArrayBuffer)) body = new URLSearchParams(body);
	return seen(path, await send(path, { method: 'POST', headers: h, body }));
}
function errCode(r) {
	if (r.status === 0) return 'no-response';
	return (r.data && (r.data.reason || r.data.error)) || ('http-' + r.status);
}
const good = (r) => r.status === 200 && r.data && r.data.ok !== false;
function el(tag, cls, text) {
	const e = document.createElement(tag);
	if (cls) e.className = cls;
	if (text != null) e.textContent = text;
	return e;
}
function put(e, v, fmt) {
	e.classList.remove('unk', 'none', 'na');
	e.textContent = '';
	let cls = '';
	let t;
	if (v instanceof Node) { e.appendChild(v); return; }
	if (v === NA) { t = '—'; cls = 'na'; }
	else if (v == null || v === 'unknown') { t = 'unknown'; cls = 'unk'; }
	else if (v === '') { t = 'not set'; cls = 'none'; }
	else t = fmt ? fmt(v) : String(v);
	e.textContent = t;
	if (cls) e.classList.add(cls);
}
function setText(id, v, fmt) { const e = $(id); if (e) put(e, v, fmt); }
function show(id, on) { const e = $(id); if (e) e.hidden = !on; }
function note(id, text, kind) {
	const e = $(id);
	if (!e) return;
	e.textContent = text || '';
	e.className = 'msg ' + (kind || '');
}
function kv(id, rows) {
	const dl = $(id);
	if (!dl) return;
	dl.textContent = '';
	for (const row of rows) {
		if (!row) continue;
		const dd = el('dd', row[2]);
		put(dd, row[1]);
		dl.append(el('dt', null, row[0]), dd);
	}
}
function setPill(e, kind, text) { if (e) { e.className = 'pill ' + kind; e.textContent = text; } }
function ask(title, body, okText, danger) {
	const d = $('dlg');
	$('dlg-t').textContent = title;
	$('dlg-b').textContent = body;
	const ok = $('dlg-ok');
	ok.textContent = okText;
	ok.className = danger === false ? 'primary' : 'danger';
	d.returnValue = '';
	return new Promise((resolve) => {
		d.addEventListener('close', () => resolve(d.returnValue === 'ok'), { once: true });
		d.showModal();
	});
}
function bytes(n) {
	if (n == null) return null;
	if (n < 1024) return n + ' B';
	if (n < 1048576) return (n / 1024).toFixed(n < 10240 ? 1 : 0) + ' KiB';
	return (n / 1048576).toFixed(1) + ' MiB';
}
function dur(ms) {
	const s = Math.floor(ms / 1000);
	if (s < 60) return s + ' s';
	const m = Math.floor(s / 60);
	if (m < 60) return m + ' min';
	const h = Math.floor(m / 60);
	if (h < 48) return h + ' h ' + (m % 60) + ' min';
	return Math.floor(h / 24) + ' d ' + (h % 24) + ' h';
}
function mmss(sec) { return Math.floor(sec / 60) + ':' + String(sec % 60).padStart(2, '0'); }
function secondsLeft(ms) { return ms == null ? 0 : Math.max(0, Math.ceil(ms / 1000)); }
const blank = (v) => v == null || v === '' || v === 'none' || v === 'ok';
const yesno = (v) => v === true ? 'yes' : v === false ? 'no' : null;
const joinp = (parts) => parts.filter(Boolean).join(' · ');
function setVersion(v) {
	if (v) $('version').textContent = /^\d/.test(v) ? 'v' + v : v;
}
function view(name) {
	show('boot', name === 'boot');
	show('login', name === 'login');
	show('nav', name === 'app');
	show('logout', name === 'app');
	for (const s of $$('[data-page]')) s.hidden = name !== 'app' || s.dataset.page !== page;
}
// A factory install: the uptime its trial ends at, as this browser's clock sees it.
let keepEnd = 0;
async function boot() {
	view('boot');
	$('boot-msg').textContent = 'Connecting to the device…';
	show('boot-retry', false);
	const s = await api('/api/session');
	if (s.status !== 200 || !s.data) {
		$('boot-msg').textContent = 'The manager is not answering (' + errCode(s) + ').';
		show('boot-retry', true);
		return;
	}
	const d = s.data;
	csrfToken = d.csrf || '';
	setVersion(d.manager_version);
	keepEnd = Date.now() + d.factory_trial_s * 1000;
	fresh = !d.enrolled;
	if (d.authenticated) return enter();
	signedOut('');
	// Asked twice if the first answer is lost: the warning below must not be.
	const p = (await api(PW_API)).data || (await api(PW_API)).data || {};
	if (p.state === 'pending') pwWait(p);
	if (p.state === 'other') note('login-note', PW_OTHER, 'warn');
}
// A new password without a session: root changes nothing until WPS is held on the device.
const PW_API = '/api/password-request';
const PW_OTHER = 'Someone else is setting a new password. If it is not you, do not press WPS.';
let fresh = false;
function pwView(id) {
	if (fresh && id === 'login-form') id = 'pw-form';
	for (const n of ['login-form', 'pw-form', 'pw-wait']) show(n, n === id);
	show('pw-back', !fresh);
	setText('h-login', id === 'login-form' ? 'Sign in' : 'Set a password');
	note('login-note', '');
	($(id).querySelector('input') || $(id)).focus();
}
async function pwAsk(ev, f) {
	const r = await post(PW_API, new FormData(f), { 'X-GHM-Password-Request': '1' });
	if (r.status === 202) return f.reset(), void pwWait(r.data);
	const code = errCode(r);
	const wait = r.data && r.data.retry_after_sec;
	note('login-note', ({
		'confirmation-mismatch': 'The two passwords differ.',
		'password-too-weak': 'Too easy to guess. Choose another one.',
		'request-pending': PW_OTHER,
		'ssh-key-request-pending': 'An SSH key change is waiting for WPS.',
		'quiet-period': 'The last request has just ended.',
	}[code] || 'Not possible: ' + code + '.') + (wait ? ' Try again in ' + mmss(wait) + '.' : ''), 'bad');
}
async function pwWait(d) {
	const end = Date.now() + d.remaining_ms;
	pwView('pw-wait');
	while (!d || d.state === 'pending') {
		setText('pw-left', mmss(secondsLeft(end - Date.now())));
		await new Promise((done) => setTimeout(done, 1000));
		d = Date.now() < end + 60000 ? (await api(PW_API)).data : { state: 'lost' };
	}
	const ok = d.state === 'confirmed';
	const text = {
		confirmed: 'Password set. Sign in with it.',
		expired: 'WPS was not pressed in time. Nothing changed.',
		refused: 'WPS was pressed too early. Nothing changed.',
		failed: 'Not saved: ' + d.reason + '.',
	}[d.state];
	if (ok) fresh = false;
	if (text) pwView(ok ? 'login-form' : 'pw-form'); else await boot();
	if (d.state === 'other') return;
	note('login-note', text || 'The device restarted. Try the new password, or set it again.', ok ? 'ok' : 'bad');
}
function enter() {
	authed = true;
	keepEnd = 0;
	page = '';
	route(true);
}
function signedOut(msg, kind) {
	authed = false;
	C = {};
	prefilled.network = prefilled.mqtt = false;
	stopTimers();
	for (const f of $$('main form')) f.reset();
	for (const e of $$('[data-page] dl.kv[id], #log, #hp, #cfg')) e.textContent = '';
	page = '';
	view('login');
	const n = $('session-note');
	n.textContent = msg || '';
	n.className = 'callout ' + (kind || '');
	n.hidden = !msg;
	pwView('login-form');
}
async function doLogin(ev, form) {
	const password = form.password.value;
	if (!password) return;
	note('login-note', 'Signing in…');
	const r = await post('/api/login', { password });
	form.password.value = '';
	if (r.status === 200 && r.data && r.data.ok) {
		if (r.data.csrf) csrfToken = r.data.csrf;
		note('login-note', '');
		$('session-note').hidden = true;
		enter();
		return;
	}
	const code = errCode(r);
	if (code === 'already-authenticated' || code === 'not-enrolled') return boot();
	const wait = r.data && r.data.retry_after_sec ? r.data.retry_after_sec : 0;
	const text = {
		'invalid-credentials': 'Wrong password.',
		locked: 'Too many attempts: sign-in is locked for ' + wait + ' s.',
		'slow-down': 'Too fast: wait ' + wait + ' s and try again.',
		'password-login-disabled': 'Password sign-in is disabled on this device.',
	}[code] || ('Sign-in failed: ' + code + (wait ? ' (retry in ' + wait + ' s)' : ''));
	note('login-note', text, 'bad');
	$('login-pw').focus();
}
async function doLogout() {
	await post('/api/logout', {});
	signedOut('Signed out.', '');
}
const TITLES = { status: 'Overview', config: 'Collector settings', access: 'Access', network: 'Network', mqtt: 'MQTT', update: 'Update' };
function route(first) {
	if (!authed) return;
	const key = location.pathname.replace(/^\/+|\/+$/g, '');
	const next = TITLES[key] ? key : 'status';
	if (next !== page) stopTimers();
	page = next;
	view('app');
	for (const a of $$('nav a')) {
		if (a.dataset.p === page) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
	}
	document.title = TITLES[page] + ' · GoHeishaMon';
	if (!first) { const h = $('h-' + page); if (h) h.focus(); }
	LOADERS[page]();
}
function navigate(ev) {
	const a = ev.target.closest('a[data-nav]');
	if (!a || ev.defaultPrevented || ev.button !== 0 || ev.metaKey || ev.ctrlKey || ev.shiftKey || ev.altKey) return;
	ev.preventDefault();
	if (!authed) return;
	if (a.pathname !== location.pathname) history.pushState(null, '', a.pathname);
	window.scrollTo(0, 0);
	route(false);
}
async function loadStatus() {
	if (C['/api/status']) renderStatus(C['/api/status']);
	const btn = $('refresh');
	btn.disabled = true;
	const r = await api('/api/status');
	if (r.status === 200 && r.data) {
		note('st-note', '');
		if (page === 'status') renderStatus(r.data);
		$('st-age').textContent = 'Updated ' + new Date().toLocaleTimeString();
	} else if (r.status !== 401) {
		note('st-note', 'Status unavailable: ' + errCode(r), 'bad');
	}
	for (const p of ['/api/network', '/api/mqtt']) {
		if (page !== 'status' || !authed) break;
		await api(p);
		if (page === 'status') renderTiles();
	}
	btn.disabled = false;
}
function tile(name, kind, label, value, sub) {
	const t = $('t-' + name);
	setPill(t.querySelector('.pill'), kind, label);
	const v = t.querySelector('.tv');
	if (value instanceof Node) { v.textContent = ''; v.appendChild(value); } else put(v, value);
	const s = t.querySelector('.ts');
	if (sub) put(s, sub); else { s.className = 'ts'; s.textContent = ' '; }
}
const obj = (v) => v && typeof v === 'object' ? v : null;
const ago = (ms) => ms == null ? '' : dur(ms) + ' ago';
const deg = (v) => v == null ? NA : (Math.round(v * 10) / 10) + ' °C';
function renderPump(d, c) {
	const r = c && obj(c.readings);
	const box = $('hp');
	box.textContent = '';
	let k = ['unk', 'No data'];
	if (r) {
		k = r.defrosting ? ['warn', 'Defrosting'] : r.heatpump_on ? ['ok', 'On'] : r.heatpump_on === false ? ['unk', 'Off'] : k;
		for (const [label, v, sub] of [
			['Mode', r.operating_mode == null ? NA : r.operating_mode, r.defrosting && 'defrost running'],
			['Outdoor', deg(r.outdoor_temp)],
			['Flow out', deg(r.outlet_temp), r.outlet_target_temp != null && 'target ' + deg(r.outlet_target_temp)],
			['Flow in', deg(r.inlet_temp), r.inlet_temp != null && r.outlet_temp != null && 'ΔT ' + (r.outlet_temp - r.inlet_temp).toFixed(1) + ' K'],
			['DHW tank', deg(r.dhw_temp), r.dhw_target_temp != null && 'target ' + deg(r.dhw_target_temp)],
			['Compressor', r.compressor_hz == null ? NA : r.compressor_hz + ' Hz', r.compressor_hz === 0 && 'idle'],
		]) {
			const s = el('div');
			const b = el('b');
			put(b, v);
			s.append(el('span', null, label), b, el('small', null, sub || ''));
			box.appendChild(s);
		}
	} else {
		box.appendChild(el('p', 'empty', c ? c.state === 'missing' ? 'The collector has published no status yet.' : 'Waiting for the first frame from the heat pump.'
			: 'This collector reports no readings' + (d.daemon_running ? '.' : ', and it is not running.')));
	}
	if (c && c.state !== 'ok') k = c.state === 'stale' ? ['warn', 'Stale'] : ['bad', 'No status'];
	setPill($('hp-pill'), k[0], k[1]);
	note('hp-note', c && c.state === 'stale' ? 'The collector last reported ' + (ago(c.age_ms) || 'a while ago') + '; these values may be out of date.' : '', 'warn');
}
function renderStatus(d) {
	setVersion(d.manager_version);
	const c = obj(d.collector);
	renderPump(d, c);
	if (c) {
		const k = { ok: ['ok', 'Running'], stale: ['warn', 'Stale'], missing: ['bad', 'No status'] }[c.state] || ['unk', 'Unknown'];
		tile('collector', k[0], k[1] + (c.state === 'stale' && c.age_ms != null ? ' · ' + dur(c.age_ms) : ''),
			c.pump_online ? 'Heat pump answering' : c.pump_online === false ? 'Heat pump not answering' : null,
			joinp([c.last_frame_age_ms != null && 'frame ' + ago(c.last_frame_age_ms), c.polls != null && c.polls + ' polls',
				c.frames != null && c.frames + ' frames']));
	} else {
		tile('collector', d.daemon_running ? 'ok' : 'bad', d.daemon_running ? 'Running' : 'Stopped',
			d.daemon_running ? (d.app_version ? 'GoHeishaMon ' + d.app_version : 'GoHeishaMon') : 'Process not found',
			d.daemon_pid != null ? 'pid ' + d.daemon_pid : '');
	}
	const ph = UPDATE_PHASES[d.update_phase] || ['unk', d.update_phase || 'Unknown'];
	tile('update', ph[0], ph[1],
		d.known_good_factory ? 'Factory application' : (blank(d.known_good_version) ? null : 'Release ' + d.known_good_version),
		!blank(d.update_reason) ? d.update_reason : (d.release_github ? 'Can fetch releases' : 'Manual upload only'));
	tile('ssh', d.sshd_listening ? 'ok' : d.sshd_running ? 'warn' : 'unk',
		d.sshd_listening ? 'Listening' : d.sshd_running ? 'Not listening' : 'Off',
		d.sshd_running ? 'Dropbear running' : 'Not running',
		d.sshd_running ? 'Owner RSA keys only' : 'Starts only with staged owner keys');
	const box = el('div');
	let worst = -1;
	if (d.mem_total_kb && d.mem_available_kb != null) {
		worst = Math.max(worst, meter(box, 'Memory', (d.mem_total_kb - d.mem_available_kb) * 1024, d.mem_total_kb * 1024));
	}
	if (d.overlay_total_bytes && d.overlay_free_bytes != null) {
		worst = Math.max(worst, meter(box, 'Overlay', d.overlay_total_bytes - d.overlay_free_bytes, d.overlay_total_bytes));
	}
	tile('storage', worst < 0 ? 'unk' : ['ok', 'warn', 'bad'][worst], worst < 0 ? 'Unknown' : ['OK', 'Low', 'Critical'][worst],
		box.childElementCount ? box : null, d.uptime_sec != null ? 'up ' + dur(d.uptime_sec * 1000) : '');
	kv('st-device', [
		['Model', !blank(d.board) && d.board !== 'unknown' ? d.model + ' (' + d.board + ')' : d.model],
		['Device ID', d.device_id, 'm'],
		['Manager', d.manager_version],
		['Application', d.app_version],
		['Base image', d.base_version],
		['Uptime', d.uptime_sec == null ? null : dur(d.uptime_sec * 1000)],
		['Enrolled', yesno(d.enrolled)],
		['Clock', d.clock_synced ? 'synchronised' : 'not synchronised'],
		['Entropy pool', d.entropy_bits == null ? null : d.entropy_bits + ' bits'],
		['Flash chip', bytes(d.flash_total_bytes)],
		['Cert SHA-256', d.cert_sha256 === 'unavailable' ? null : d.cert_sha256, 'm'],
	]);
	renderLog(d);
	renderTiles();
}
function meter(host, label, used, total) {
	const m = el('div', 'meter');
	const frac = used / total;
	const lvl = frac >= 0.95 ? 2 : frac >= 0.85 ? 1 : 0;
	const bar = el('i', ['', 'warn', 'bad'][lvl]);
	bar.style.width = Math.min(100, Math.round(frac * 100)) + '%';
	const b = el('b');
	b.appendChild(bar);
	m.append(el('span', null, label + ' ' + Math.round(frac * 100) + '%'), el('span', null, bytes(used) + ' / ' + bytes(total)), b);
	host.appendChild(m);
	return lvl;
}
const UPDATE_PHASES = {
	none: ['ok', 'Idle'], staging: ['warn', 'Receiving'], staged: ['warn', 'Staged'], pending: ['warn', 'Awaiting approval'],
	trial: ['warn', 'On trial'], committed: ['ok', 'Committed'], restoring: ['warn', 'Restoring'],
	restored: ['warn', 'Rolled back'], failed: ['bad', 'Failed'],
};
function renderTiles() {
	const s = C['/api/status'] || {};
	const m = C['/api/mqtt'];
	const c = obj(s.collector);
	const live = obj(m && m.collector);
	if (c && c.mqtt_online != null) {
		tile('mqtt', c.mqtt_online ? 'ok' : 'bad', c.mqtt_online ? 'Connected' : 'Disconnected',
			brk(live) || brk(m),
			joinp([c.broker_state !== 'online' && c.broker_state, c.last_publish_age_ms != null && 'published ' + ago(c.last_publish_age_ms),
				c.sent != null && c.sent + ' sent']));
	} else if (m) {
		const x = brk(live) ? live : m;
		const b = brk(x);
		tile('mqtt', b ? 'unk' : 'warn', b ? 'Configured' : 'Not set', b || 'No broker', b ? x.topic_base : 'The collector publishes nothing');
	}
	const n = C['/api/network'];
	const alerts = $('st-alerts');
	alerts.textContent = '';
	if (n) {
		const live = n.live;
		const eff = n.effective;
		const addr = live ? (live.address ? live.address + (live.prefix != null ? '/' + live.prefix : '') : null) : (eff ? eff.address : null);
		const carrier = live ? live.carrier : (eff ? ({ up: true, down: false, '1': true, '0': false })[eff.carrier] : undefined);
		let k = addr && addr !== 'unknown' ? ['ok', 'Online'] : ['unk', 'Unknown'];
		if (carrier === false) k = ['bad', 'No link'];
		if (n.pending) k = ['warn', 'Confirm pending'];
		tile('network', k[0], k[1], addr,
			live ? joinp([live.interface, live.kind === 'wifi' ? (live.ssid ? 'Wi-Fi ' + live.ssid : 'Wi-Fi') : live.kind, live.hostname])
				: joinp([eff && eff.interface !== 'unknown' && eff.interface, n.configured ? 'managed' : 'not managed here']));
		if (n.pending) {
			alert(alerts, 'warn', 'A network change awaits confirmation (' + mmss(secondsLeft(n.pending.remaining_ms)) + ' left).', '/network', 'Review');
		}
	}
	if (s.keep_failed) alert(alerts, 'bad', 'v2 is not kept yet. Retrying.', '/update', 'Details');
	const up = s.update_phase;
	if (up === 'pending') alert(alerts, 'warn', 'A signed release awaits your approval.', '/update', 'Review');
	if (up === 'trial' || up === 'restoring') alert(alerts, 'warn', 'An update transaction is in progress.', '/update', 'Watch');
	if (up === 'restored' || up === 'failed') alert(alerts, up === 'failed' ? 'bad' : 'warn', 'The last update ' + (up === 'failed' ? 'failed' : 'was rolled back') + (blank(s.update_reason) ? '.' : ' (' + s.update_reason + ').'), '/update', 'Details');
}
function alert(host, kind, text, href, label) {
	const p = el('p', 'callout alert ' + kind);
	const a = el('a', null, label);
	a.href = href;
	a.setAttribute('data-nav', '');
	p.append(el('span', null, text), a);
	host.appendChild(p);
}
function renderLog(d) {
	const ol = $('log');
	ol.textContent = '';
	const lines = (typeof d.log === 'string' ? d.log : '').split('\n').filter((l) => l.length > 0);
	for (const line of lines) {
		ol.appendChild(el('li', /\b(error|fail|failed|refused|denied|panic)\b/i.test(line) ? 'e' : /\bwarn/i.test(line) ? 'w' : '', line));
	}
	if (!lines.length) {
		ol.appendChild(el('li', 'x', d.log_source === 'missing' ? 'The collector has not written a log yet.'
			: d.log_source === 'unreadable' ? 'The log file exists but could not be read.' : 'No log lines available.'));
	}
	const dropped = d.log_lines_dropped > 0 ? ' ' + d.log_lines_dropped + ' older lines were not sent.' : '';
	$('log-note').textContent = 'Redacted on the device before it is sent.' + dropped;
	filterLog();
	ol.scrollTop = ol.scrollHeight;
}
function filterLog() {
	const q = $('log-filter').value.trim().toLowerCase();
	const items = $('log').querySelectorAll('li:not(.x)');
	let shown = 0;
	for (const li of items) {
		const hit = !q || li.textContent.toLowerCase().includes(q);
		li.hidden = !hit;
		if (hit) shown += 1;
	}
	$('log-count').textContent = items.length ? (q ? shown + ' of ' + items.length + ' lines' : items.length + ' lines') : '';
}
async function helperOp(path, title, body, okText, done) {
	if (!(await ask(title, body, okText))) return;
	const r = await post(path, {});
	note('ops-note', r.status === 200 ? done : 'Refused: ' + errCode(r), r.status === 200 ? 'ok' : 'bad');
}
async function loadAccess() {
	renderAccessStatus();
	loadSsh();
	const r = await loadRecovery();
	if (r.status !== 200 && r.status !== 401) note('recovery-note', 'Recovery state unavailable: ' + errCode(r), 'bad');
	if (!C['/api/status'] && page === 'access' && authed) {
		await api('/api/status');
		renderAccessStatus();
	}
}
function renderAccessStatus() {
	const s = C['/api/status'];
	if (!s) return;
	setText('acc-cert', s.cert_sha256 === 'unavailable' ? null : s.cert_sha256);
	setPill($('acc-ssh'), s.sshd_listening ? 'ok' : s.sshd_running ? 'warn' : 'unk',
		s.sshd_listening ? 'Running, listening' : s.sshd_running ? 'Running, not listening' : 'Not running');
}
// Root SSH keys: the web only proposes; WPS on the device confirms (sshkeys.zig).
let sshTimer = 0;
let sshWas = '';
async function loadSsh() {
	const r = await api('/api/ssh-keys');
	if (r.status === 200) renderSsh(r.data);
	else if (r.status !== 401) note('ssh-note', 'Unavailable: ' + errCode(r), 'bad');
}
function renderSsh(d) {
	kv('ssh-keys', d.keys.length ? [] : [['Keys', d.keys_readable ? '' : null]]);
	for (const k of d.keys) {
		const b = el('button', 'sm danger-o', 'Remove');
		b.onclick = () => sshReq('remove', { fingerprint: k.fingerprint });
		const dd = el('dd', 'm', k.fingerprint + ' ');
		dd.append(b);
		$('ssh-keys').append(el('dt', null, joinp([k.comment, k.alg + ' ' + k.bits])), dd);
	}
	const ok = d.state === 'confirmed';
	show('ssh-wait', d.state === 'pending');
	clearTimeout(sshTimer);
	if (d.state === 'pending') {
		setText('ssh-fp', d.op + ' ' + d.fingerprint);
		setText('ssh-left', mmss(secondsLeft(d.remaining_ms)));
		sshTimer = setTimeout(() => page === 'access' && loadSsh(), 1000);
	} else if (sshWas === 'pending') note('ssh-note', ok ? 'Confirmed on the device.' : 'Not changed: ' + d.reason, ok ? 'ok' : 'bad');
	sshWas = d.state;
}
async function sshReq(op, body) {
	const f = $('ssh-form');
	if (!(body.password = f.password.value)) return f.password.focus();
	const r = await post('/api/ssh-keys/' + op, body);
	f.password.value = '';
	note('ssh-note', r.status === 202 ? '' : 'Refused: ' + errCode(r), 'bad');
	if (r.status === 202) { f.reset(); renderSsh(r.data); }
}
async function loadRecovery() {
	const r = await api('/api/recovery');
	if (r.status === 200) renderRecovery(r.data);
	return r;
}
function renderRecovery(d) {
	const on = !!d.ap_active;
	show('ap-stop', on);
	setPill($('ap-pill'), on ? 'warn' : 'unk', on ? 'On' : 'Off');
	kv('ap-kv', [
		['State', on ? 'on · ' + d.ap_state : (d.ap_state === 'absent' ? 'off' : 'off · ' + d.ap_state)],
		['Reason', blank(d.ap_reason) ? NA : d.ap_reason],
		['Network name', on ? d.ssid : NA, 'm'],
		['Interface', on ? d.iface : NA, 'm'],
		['Time left', on ? mmss(secondsLeft(d.remaining_ms)) : NA],
		['Button witness', d.witnessed ? 'yes · ' + (d.gesture || 'gesture not named') + (d.boot_matches ? ', this boot' : ', older boot (ignored)')
			: 'none'],
		['Recovery credential', d.credential_present ? 'stored' : ''],
		['Fingerprint', d.credential_present ? d.credential_fingerprint : NA, 'm'],
	]);
}
async function changePassword(ev, form) {
	const r = await post('/api/password', {
		current_password: form.current_password.value,
		new_password: form.new_password.value,
		confirm_password: form.confirm_password.value,
	});
	form.reset();
	if (r.status === 200) {
		signedOut('Password changed; every session was signed out.', 'ok');
		return;
	}
	note('password-note', 'Not changed: ' + errCode(r), 'bad');
}
async function stopAp() {
	const r = await post('/api/recovery/stop', {});
	note('recovery-note', r.status === 200 ? 'Recovery access point stopped.' : 'Refused: ' + errCode(r), r.status === 200 ? 'ok' : 'bad');
	await loadRecovery();
}
async function rotateCredential(ev, form) {
	if (!(await ask('Rotate the recovery credential?', 'The USB credential stops working and a running access point turns off.', 'Rotate'))) return;
	const r = await post('/api/recovery/rotate', { confirm: 'ROTATE', password: form.password.value });
	form.reset();
	const d = r.data || {};
	if (r.status === 200 && d.ok) {
		note('recovery-note', 'New recovery credential, fingerprint ' + d.credential_fingerprint + '. Only a USB re-enrolment writes it out.', 'ok');
	} else {
		note('recovery-note', 'Not rotated: ' + errCode(r), 'bad');
	}
	await loadRecovery();
}
async function factoryReset(ev, form) {
	if (form.confirm.value !== 'ERASE') { note('reset-note', 'Type ERASE exactly to confirm.', 'bad'); return; }
	if (!(await ask('Factory reset this device?', 'Every password, session, credential and certificate is destroyed. This cannot be undone.', 'Erase everything'))) return;
	const r = await post('/api/reset', { confirm: form.confirm.value, password: form.password.value });
	form.reset();
	if (r.status === 200 && r.data && r.data.ok) return boot();
	note('reset-note', 'Not reset: ' + errCode(r), 'bad');
}
const NET_FIELDS = ['ssid', 'ip', 'netmask', 'gateway', 'dns', 'hostname'];
const MQTT_FIELDS = ['host', 'port', 'keepalive', 'topic_base', 'set_base', 'client_id', 'username'];
const prefilled = { network: false, mqtt: false };
let pendingDeadline = 0;
let pendingTimer = 0;
// The open page's one-shot reload: the network page after a window closes, the Update page's
// next slot-view ask. Leaving the page clears it (stopTimers).
let pageTimer = 0;
async function loadView(path, name, render, noteId, what) {
	if (C[path]) render(C[path]);
	const r = await api(path);
	if (r.status === 200) { if (page === name) render(r.data); }
	else if (r.status !== 401) note(noteId, what + ' unavailable: ' + errCode(r), 'bad');
}
const loadNetwork = () => loadView('/api/network', 'network', renderNetwork, 'network-note', 'Network settings');
function renderNetwork(d) {
	const live = obj(d.live);
	const eff = d.effective;
	if (live) {
		const wifi = live.kind === 'wifi';
		kv('net-live', [
			['Interface', joinp([live.interface, wifi ? 'Wi-Fi' : live.kind === 'wired' && 'wired'])],
			['Wi-Fi network', wifi ? live.ssid : NA],
			['Address', live.address ? live.address + (live.prefix != null ? '/' + live.prefix : '') : live.address, 'm'],
			['Gateway', live.gateway === null ? '' : live.gateway, 'm'],
			['DNS', Array.isArray(live.dns) ? live.dns.join(', ') : null, 'm'],
			['Hostname', live.hostname],
			['Link', joinp([live.carrier === true ? 'carrier' : live.carrier === false ? 'no carrier' : '', live.operstate]) || null],
			['Link quality', wifi ? live.link_quality : NA],
		]);
	} else if (eff) {
		kv('net-live', [
			['Interface', eff.interface, 'm'], ['Address', eff.address, 'm'], ['State', eff.state],
			['Carrier', { 1: 'yes', 0: 'no' }[eff.carrier] || eff.carrier], ['Link quality', eff.link_quality], ['Hostname', eff.hostname],
		]);
	} else {
		kv('net-live', [['Interface', null], ['Address', null]]);
	}
	const age = eff && eff.written_ms != null ? 'Changed at uptime ' + dur(eff.written_ms) + '.' : '';
	$('net-live-note').textContent = live ? 'Live from the kernel. ' + age : (d.live === null ? 'No interface is up right now. ' : '') +
		(eff ? 'From the last change report. ' + age : 'No address reported yet.');
	show('net-unmanaged', !d.configured);
	if (d.configured) {
		const st = d.protocol === 'static';
		kv('net-stored', [
			['Addressing', d.protocol === 'dhcp' ? 'DHCP' : d.protocol],
			['Wi-Fi network', d.ssid ? d.ssid : 'none (wired only)'],
			['Passphrase', d.ssid ? (d.psk_present ? 'stored' : '') : NA],
			['IP address', st ? d.ip : NA, 'm'], ['Netmask', st ? d.netmask : NA, 'm'],
			['Gateway', st ? d.gateway : NA, 'm'], ['DNS', st ? d.dns : NA, 'm'],
			['Hostname', d.hostname],
		]);
	} else {
		$('net-stored').textContent = '';
	}
	$('net-stored').hidden = !d.configured;
	renderTxn('net-txn', d.txn);
	if (d.configured && !prefilled.network) {
		$('protocol').value = d.protocol === 'static' ? 'static' : 'dhcp';
		for (const k of NET_FIELDS) if (!$(k).value && d[k]) $(k).value = d[k];
		prefilled.network = true;
	}
	showStatic();
	renderPending(d.pending);
}
function renderTxn(id, t) {
	show(id + '-box', !!t);
	if (!t) return;
	kv(id, [
		['Phase', joinp([t.phase, t.window_open ? 'window open' : ''])],
		['Outcome', t.outcome === 'none' ? NA : t.outcome],
		t.gates_access && ['Fallback', t.fallback],
		t.attempts != null && ['Restore attempts', t.attempts],
		t.access_pinned && t.access_address && ['Access address', t.access_address, 'm'],
		['Transaction', t.id, 'm'],
	]);
}
function renderPending(p) {
	clearInterval(pendingTimer);
	pendingTimer = 0;
	show('pending-card', !!p);
	if (!p) return;
	setText('pending-id', p.id);
	$('confirm-id').value = p.id || '';
	const link = $('pending-url');
	if (p.url) {
		link.href = p.url;
		link.textContent = p.address || p.url;
	}
	pendingDeadline = Date.now() + secondsLeft(p.remaining_ms) * 1000;
	tickPending();
	pendingTimer = setInterval(tickPending, 1000);
}
function tickPending() {
	const left = secondsLeft(pendingDeadline - Date.now());
	$('pending-remaining').textContent = mmss(left);
	if (left > 0) return;
	clearInterval(pendingTimer);
	pendingTimer = 0;
	note('network-note', 'The window closed: the previous configuration is being restored.', 'warn');
	clearTimeout(pageTimer);
	pageTimer = setTimeout(() => { if (page === 'network' && !document.hidden) loadNetwork(); }, 5000);
}
function showStatic() { $('static-fields').hidden = $('protocol').value !== 'static'; }
function filled(form, names) {
	const out = {};
	for (const name of names) {
		const e = form.elements.namedItem(name);
		if (e && e.value) out[name] = e.value;
	}
	return out;
}
function networkFields(form) {
	const out = filled(form, ['protocol'].concat(NET_FIELDS));
	if (form.psk.value) out.psk = form.psk.value;
	if ($('wifi-remove').checked) {
		out.ssid = 'clear';
		out.psk = 'clear';
	}
	return out;
}
async function applyNetwork(ev, form) {
	if (!(await ask('Apply the network change?', 'Confirm from the new address in time, or the device restores the previous settings itself.', 'Apply', false))) return;
	note('network-note', 'Applying…');
	const r = await post('/api/network/apply', networkFields(form));
	const d = r.data || {};
	if (r.status === 0) {
		note('network-note', 'The device stopped answering. Try the new and old address, then local recovery.', 'warn');
		return;
	}
	if (r.status === 200 && d.ok) {
		if (d.pending) {
			note('network-note', 'Applied as a candidate. Open ' + (d.pending.url || 'the new address') + ' and confirm within ' +
				mmss(secondsLeft(d.pending.remaining_ms)) + ', or it is undone.', 'warn');
		} else note('network-note', 'Applied and kept.', 'ok');
	} else {
		const reason = errCode(r);
		if (['no-known-configuration', 'known-file-invalid', 'rollback-unverified'].includes(reason)) {
			note('network-note', 'Refused: no verified rollback configuration (' + reason + '). Provision the first configuration locally.', 'bad');
		} else if (d.txn && d.txn.phase === 'staged') {
			note('network-note', 'Not confirmed (' + reason + '): the previous settings are being restored.', 'warn');
		} else {
			note('network-note', 'Apply did not complete (' + reason + '). Check the live settings before retrying.', 'bad');
		}
	}
	await loadNetwork();
}
async function confirmTxn(ev, form) {
	const r = await post('/api/txn/confirm', { kind: form.kind.value, id: $('confirm-id').value });
	if (good(r)) {
		note('network-note', 'Confirmed and stored.', 'ok');
	} else {
		note('pending-note', 'Not confirmed: ' + errCode(r) + '. It is undone when the window closes.', 'bad');
	}
	await loadNetwork();
}
function revertTxn(kind, noteId, reload) {
	return async function () {
		if (!(await ask('Revert the last ' + (kind === 'mqtt' ? 'MQTT' : 'network') + ' change?', 'The previous stored configuration is put back.', 'Revert'))) return;
		const r = await post('/api/txn/revert', { kind });
		note(noteId, good(r) ? 'Reverted to the previous configuration.' : 'Not reverted: ' + errCode(r), good(r) ? 'ok' : 'bad');
		await reload();
	};
}
const loadMqtt = () => loadView('/api/mqtt', 'mqtt', renderMqtt, 'mqtt-note', 'MQTT settings');
const brk = (x) => x && x.host ? x.host + ':' + (x.port || 1883) : null;
const yn = (b, y, n) => b == null ? null : b ? y : n;
function renderMqtt(d) {
	const on = !!d.configured;
	const file = (v) => v === 'none' ? '' : v;
	const c = obj(d.collector) || {};
	const lv = (v) => c.source === 'ok' ? v : NA;
	kv('mq-live', [
		['Settings file', c.source === 'ok' ? 'read' : c.source],
		['Broker', lv(brk(c) || c.host), 'm'],
		['Topic base', lv(c.topic_base), 'm'],
		['Command topic', lv(c.readonly ? NA : c.set_base), 'm'],
		['Client id', lv(c.client_id), 'm'],
		['Username', lv(yn(c.username_set, 'set', ''))],
		['Password', lv(yn(c.password_set, 'set', ''))],
		['TLS', lv(yn(c.tls, 'on', 'off'))],
		['Writes', lv(yn(c.readonly, 'read-only', 'allowed'))],
		['Keepalive', lv(c.keepalive != null ? c.keepalive + ' s' : null)],
	]);
	kv('mq-kv', [
		['Configured', on ? 'yes' : 'no · the collector keeps its settings file'],
		['Broker', on ? d.host + (d.port ? ':' + d.port : '') : NA, 'm'],
		['Topic base', on ? d.topic_base : NA, 'm'],
		['Command topic', on ? (d.readonly ? NA : d.set_base) : NA, 'm'],
		['Client id', on ? d.client_id : NA, 'm'],
		['Username', on ? d.username : NA],
		['Password', on ? (d.password_present ? 'stored' : '') : NA],
		['TLS', on ? (d.tls ? 'on' : 'off') : NA],
		['Writes', on ? (d.readonly ? 'read-only, commands refused' : 'allowed') : NA],
		['Keepalive', on && d.keepalive != null ? d.keepalive + ' s' : NA],
		['CA certificate', file(d.ca)],
		['Client certificate', file(d.client_cert)],
		['Client key', file(d.client_key)],
	]);
	renderTxn('mq-txn', d.txn);
	const s = on ? d : c.source === 'ok' ? c : null;
	if (s && !prefilled.mqtt) {
		for (const k of MQTT_FIELDS) {
			if (!$(k).value && s[k] != null && s[k] !== '') $(k).value = s[k];
		}
		if (s.tls != null) $('tls').checked = !!s.tls;
		if (s.readonly != null) $('readonly').checked = !!s.readonly;
		if (!on && (c.username_set || c.password_set)) note('mqtt-note', 'Re-enter the collector\'s broker login.');
		prefilled.mqtt = true;
	}
}
function mqttFormFields(form) {
	const out = filled(form, MQTT_FIELDS);
	if (form.password.value) out.password = form.password.value;
	if ($('ca-remove').checked) out.ca_pem = 'clear';
	out.tls = $('tls').checked ? 'true' : 'false';
	out.readonly = $('readonly').checked ? 'true' : 'false';
	return out;
}
async function pemText(id, label) {
	const e = $(id);
	if (!e.files || e.files.length === 0) return null;
	const f = e.files[0];
	if (f.size > PEM_LIMIT) throw new Error(label + ' is ' + bytes(f.size) + ', over the ' + bytes(PEM_LIMIT) + ' limit');
	return await f.text();
}
async function applyMqtt(ev, form) {
	let fields;
	try {
		fields = mqttFormFields(form);
		const ca = await pemText('ca-file', 'CA certificate');
		if (ca !== null) fields.ca_pem = ca;
		const cert = await pemText('cert-file', 'Client certificate');
		const key = await pemText('key-file', 'Client key');
		if ($('cert-remove').checked) {
			if (cert !== null || key !== null) throw new Error('untick "remove" if you are uploading new material');
			fields.cert_pem = 'clear';
			fields.key_pem = 'clear';
		} else if ((cert === null) !== (key === null)) {
			throw new Error('a client certificate and its key must be chosen together');
		} else if (cert !== null) {
			fields.cert_pem = cert;
			fields.key_pem = key;
		}
	} catch (e) {
		note('pem-note', 'Not applied: ' + e.message, 'bad');
		return;
	}
	note('pem-note', '');
	note('mqtt-note', 'Applying…');
	const r = await post('/api/mqtt/apply', fields);
	if (good(r)) note('mqtt-note', 'Applied; collector restarted.', 'ok');
	else note('mqtt-note', 'Nothing was changed: ' + errCode(r), 'bad');
	for (const id of ['ca-file', 'cert-file', 'key-file']) $(id).value = '';
	form.password.value = '';
	await loadMqtt();
}
const hexOf = (buf) => Array.from(new Uint8Array(buf), (b) => b.toString(16).padStart(2, '0')).join('');
let pollTimer = 0;
let pollWanted = false;
let uploading = false;
let trialNoted = false;
// One list for the whole "What is running" card, so the base rows share the grid (and its
// label column) with the application rows; each loader replaces only its own part.
let runRows = [];
let baseRows = [];
async function loadUpdate(d) {
	if (!d) {
		const r = await api('/api/update');
		if (r.status !== 200 || !r.data) {
			if (r.status !== 401) note('update-note', 'Update state unavailable: ' + errCode(r), 'bad');
			if (pollWanted) schedulePoll(5000);
			return null;
		}
		d = r.data;
	}
	if (page !== 'update') return d;
	const phase = d.update_phase;
	const none = phase === 'none';
	const live = phase === 'trial' || phase === 'restoring';
	const pending = phase === 'pending';
	const staging = phase === 'staging' || phase === 'staged';
	const ph = UPDATE_PHASES[phase] || ['unk', phase];
	setPill($('phase'), ph[0], ph[1]);
	kv('run-kv', (runRows = [
		['Application live', live ? d.pending_version + (phase === 'trial' ? ' (on trial)' : ' (being replaced)')
			: d.known_good_factory ? 'factory application' : d.known_good_version],
		['Known-good release', d.known_good_factory ? 'factory application' : d.known_good_version],
		['Last reason', blank(d.update_reason) ? NA : d.update_reason],
		['Restores since commit', d.restore_count],
		['Decided at this boot', blank(d.reconcile) ? NA : d.reconcile + (blank(d.reconcile_reason) ? '' : ' (' + d.reconcile_reason + ')')],
		['This device', d.model + ' / ' + d.target + ' / base ' + d.base_version, 'm'],
		['Channel', d.channel],
	]).concat(baseRows));
	show('cand-none', none);
	show('cand-kv', !none);
	kv('cand-kv', none ? [] : [
		['Version', d.pending_version],
		['Release counter', d.pending_counter === null ? '' : d.pending_counter],
		['Size', bytes(d.pending_bytes)],
		['Received', d.pending_bytes ? bytes(d.received_bytes) + ' (' + Math.floor((100 * d.received_bytes) / d.pending_bytes) + '%)' +
			(d.download_stage ? ' · ' + d.download_stage : '') : bytes(d.received_bytes)],
		['Digest', d.staged_digest, 'm'],
		['Source', d.update_source],
	]);
	const details = [d.manifest_refusal, d.download_reason].filter((x) => !blank(x));
	if (d.release_extra_anchors > 0) details.push(d.release_extra_anchors + ' extra signing key(s) adopted at startup');
	show('detail-row', details.length > 0);
	kv('detail-row', [['Detail', details.join(' · ')]]);
	setText('free', d.stage_free_bytes === null ? null : bytes(d.stage_free_bytes) + ' free' +
		(d.stage_limit_bytes ? ', capped at ' + bytes(d.stage_limit_bytes) : ''));
	const approve = $('approve');
	approve.disabled = !pending;
	approve.textContent = pending ? 'Approve and activate ' + (d.pending_version || 'candidate') : 'Approve and activate';
	$('discard').disabled = !(pending || staging);
	$('check').disabled = !d.github_available || live || uploading;
	setText('github-state', d.github_available
		? 'This device can fetch releases itself.'
		: 'Over-the-air fetch is off (' + (d.github_refusal || 'unavailable') + '). Upload a signed bundle.');
	const tp = $('trial-progress');
	tp.hidden = !(staging && d.pending_bytes);
	if (!tp.hidden) tp.value = Math.floor((100 * d.received_bytes) / d.pending_bytes);
	if (live) {
		note('update-note', 'A transaction owns the device: ' + (d.trial_polls || 0) + ' health check' + (d.trial_polls === 1 ? '' : 's') + ' so far' +
			(d.trial_remaining_ms != null ? ', ' + Math.ceil(d.trial_remaining_ms / 1000) + ' s left' : '') +
			'. If the application misbehaves, restore the factory one.', 'warn');
		trialNoted = true;
	} else if (trialNoted) {
		note('update-note', '');
		trialNoted = false;
	}
	const busy = phase === 'staging' || live || !!d.download_stage;
	if (busy && !uploading) schedulePoll(2000);
	else stopPoll();
	return d;
}
function schedulePoll(ms) {
	pollWanted = true;
	clearTimeout(pollTimer);
	pollTimer = setTimeout(() => {
		pollTimer = 0;
		if (!authed || page !== 'update' || uploading || document.hidden) return;
		loadUpdate();
	}, ms);
}
function stopPoll() { pollWanted = false; clearTimeout(pollTimer); pollTimer = 0; }
function stopTimers() {
	stopPoll();
	clearInterval(pendingTimer);
	pendingTimer = 0;
	clearTimeout(pageTimer);
	asks = 3, baseErr = '';
}
async function updateAction(path, okText, noteId) {
	note(noteId, 'Working…');
	const r = await post(path);
	note(noteId, good(r) ? okText + '.' : 'Refused: ' + errCode(r), good(r) ? 'ok' : 'bad');
	await loadUpdate(r.data && r.data.update_phase ? r.data : null);
}
async function approveUpdate() {
	if (!(await ask('Activate this release?', 'The application restarts; the previous one returns if the new one is not healthy.', 'Activate', false))) return;
	await updateAction('/api/update/approve', 'Activated; watching the application now', 'update-note');
}
async function discardUpdate() {
	if (!(await ask('Discard the candidate?', 'The staged bytes are thrown away.', 'Discard'))) return;
	await updateAction('/api/update/discard', 'Candidate discarded', 'update-note');
}
async function restoreFactory() {
	if (!(await ask('Restore the factory application?', 'The factory copy replaces the running binary and restarts. Configuration stays.', 'Restore'))) return;
	await updateAction('/api/update/restore', 'Factory application restored', 'restore-note');
}
async function checkReleases() {
	note('update-note', 'Asking the release channel…');
	const r = await post('/api/update/check');
	note('update-note', good(r) ? 'Checking the release channel.' : 'Not checked: ' + errCode(r), good(r) ? 'ok' : 'bad');
	await loadUpdate(r.data && r.data.update_phase ? r.data : null);
}
async function uploadBundle(ev, form) {
	const manifest = $('manifest-file').files[0];
	const signature = $('signature-file').files[0];
	const artifact = $('artifact-file').files[0];
	const bar = $('upload-progress');
	if (!manifest || !signature || !artifact) {
		note('update-note', 'Pick the manifest, its .sig and the artifact it names.', 'bad');
		return;
	}
	if (signature.size !== 64) {
		note('update-note', 'A signature is 64 bytes; this file is ' + signature.size + '. Use the binary .sig, not a checksum list.', 'bad');
		return;
	}
	uploading = true;
	stopPoll();
	bar.hidden = false;
	bar.value = 0;
	note('update-note', 'Verifying the manifest…');
	let base = false;
	const consent = !$('legacy-row').hidden && $('legacy-ok').checked;
	try {
		// The manifest's component picks the route; each route verifies it again.
		try { base = JSON.parse(await manifest.text()).component === 'base'; } catch (e) { }
		const p = base ? '/api/base' : '/api/update';
		const r = await post(p + '/manifest', await manifest.arrayBuffer(), {
			'Content-Type': 'application/json',
			'X-GHM-Signature': hexOf(await signature.arrayBuffer()),
		});
		const d = r.data || {};
		if (!good(r)) {
			note('update-note', 'Manifest refused: ' + errCode(r) + (d.manifest_refusal ? ' (' + d.manifest_refusal + ')' : ''), 'bad');
			return;
		}
		const total = base ? d.stage.size : d.pending_bytes;
		const chunk = d.upload_chunk_bytes || 40960;
		const buf = await artifact.arrayBuffer();
		if (buf.byteLength !== total) {
			note('update-note', 'This artifact is ' + buf.byteLength + ' bytes; the manifest promises ' + total + '. Discard the candidate to start over.', 'bad');
			return;
		}
		let off = 0;
		while (off < buf.byteLength) {
			const n = Math.min(chunk, buf.byteLength - off);
			const u = await post(p + '/upload', buf.slice(off, off + n), {
				'Content-Type': 'application/octet-stream',
				'X-GHM-Offset': String(off),
			});
			if (!good(u)) {
				note('update-note', 'Upload stopped at ' + bytes(off) + ': ' + errCode(u), 'bad');
				return;
			}
			off += n;
			bar.value = Math.round((off / buf.byteLength) * 100);
			note('update-note', 'Uploading… ' + bytes(off) + ' of ' + bytes(buf.byteLength));
		}
		const f = await post(p + '/upload/finish');
		if (good(f)) {
			note('update-note', 'Staged and hashed: ' + (f.data.pending_version || 'the candidate') + ' matches the signed manifest.', 'ok');
			form.reset();
			if (base) return installBase(f.data, consent);
		} else {
			note('update-note', 'Not staged: ' + errCode(f) + '. The bytes do not match the manifest.', 'bad');
		}
	} catch (e) {
		note('update-note', 'Upload failed: a file could not be read.', 'bad');
	} finally {
		uploading = false;
		bar.hidden = true;
	}
	await loadUpdate();
}
// Base image: root writes the other slot and restarts into it on trial; commit keeps it.
let baseEnd = 0, asks = 3, baseErr = '';
// No complete slot view (none since boot, or root's slot script did not answer): ask root, which
// hashes the other slot, slow just after boot. Its answer carries the view. Three asks at most:
// the first at once, the others 30 s after the answer before, none while the tab is hidden, and
// at most one waits. Only an ask sent counts (asks); a view or entering a page (stopTimers) resets
// the count. The last refused ask's code (baseErr) stays on the page until stopTimers clears it.
// w: still asking. send() queues every request, so the rest of the page waits for root too.
function baseAsk(n) {
	clearTimeout(pageTimer);
	pageTimer = setTimeout(() => document.hidden ? baseAsk() : (asks--, post('/api/base/status').then((r) => (good(r) || (baseErr = ': ' + errCode(r) + '. Reload.'), loadBase(r.data)))), !n * 3e4);
}
async function loadBase(d) {
	d = d || (await api('/api/base')).data || {};
	if (page !== 'update') return;
	const s = d.slots, w = d.slots_pending && asks, t = (s || d).trial_remaining_s;
	if (s) asks = 3;
	if (w) baseAsk(w > 2);
	const trial = s && s.trial === 'uncommitted';
	baseEnd = t != null && Date.now() + t * 1000;
	show('legacy-row', s && s.other !== 'v2');
	show('base-commit', trial);
	kv('run-kv', runRows.concat(baseRows = [
		['Base slot', s ? s.booted + (trial ? ', on trial' : '') : w ? 'Reading…' : 'Unknown' + baseErr],
		baseEnd && ['Reverts in', el('b')],
		s && ['Other slot', { v2: 'v2 base', legacy: 'stock 1.2.0' }[s.other] || s.other],
		s && ['Base counter', s.base_counter],
	]));
	tickBase();
}
function tickBase() {
	const b = $('run-kv').querySelector('b');
	if (b) b.textContent = mmss(secondsLeft(baseEnd - Date.now()));
	const k = secondsLeft(keepEnd - Date.now());
	show('keep', k);
	setText('keep', 'Signing in keeps v2. Without it, the previous firmware returns in ' + mmss(k) + '.');
}
async function installBase(d, consent) {
	const go = await ask('Install base ' + d.stage.version + '?', 'The device restarts into it on trial. Commit it there, or it reverts by itself.', 'Install', false);
	const r = go && await post('/api/base/install', consent ? { replace_legacy_slot: 'true' } : null);
	if (r && r.data && r.data.ok) return watchBase();
	note('update-note', go ? 'Install refused: ' + errCode(r) : 'Base image discarded.', go ? 'bad' : '');
	await post('/api/base/discard');
	loadBase();
}
async function watchBase() {
	const r = await api('/api/base');
	const i = (r.data && r.data.install) || {};
	if (i.state === 'failed') {
		note('update-note', 'Base install failed: ' + i.reason + (i.detail ? ' (' + i.detail + ')' : ''), 'bad');
		return loadBase(r.data);
	}
	if (r.status === 200 && i.state !== 'rebooting') {
		note('update-note', 'Writing the other slot: ' + (i.step || 'queued') + '…', 'warn');
		return setTimeout(watchBase, 3000);
	}
	note('update-note', 'Restarting into the new base: sign in again in two minutes and commit it.', 'warn');
}
async function commitBase() {
	if (!(await ask('Keep this base?', 'The trial ends; the device stays on it.', 'Commit', false))) return;
	const r = await post('/api/base/commit');
	note('update-note', good(r) ? 'Base committed.' : 'Not committed: ' + errCode(r), good(r) ? 'ok' : 'bad');
	loadBase(r.data && r.data.stage && r.data);
}
async function loadLed() {
	const r = await api('/api/led'), f = $('led-form'), d = obj(r.data) || {}, ok = r.status === 200;
	if (page !== 'config' || r.status === 401) return;
	// Only a mode root reported can be sent back, and a file root will not rewrite would only
	// get a 409: the reason text already says why.
	for (const e of f.elements) e.disabled = !(ok && d.mode && d.source !== 'unsupported');
	if (d.mode) f.mode.value = d.mode;
	$('led-now').textContent = ok ? 'Now: ' + (d.mode || 'unknown') + ' (' + d.why + '). Applies within ' + d.applies_within_s + ' s; the collector keeps running.' : 'Unavailable: ' + errCode(r);
}
async function applyLed(ev, f) {
	note('led-note', 'Applying…');
	const r = await post('/api/led/apply', { mode: f.mode.value });
	// The API's promise: a 503 (or no answer) means root may or may not have changed the file;
	// any other failure means it did not.
	note('led-note', good(r) ? 'Saved.' : r.status && r.status != 503 ? 'Not changed: ' + errCode(r) : 'Outcome unknown (' + errCode(r) + '): reload to see the mode now.', good(r) ? 'ok' : 'bad');
	await loadLed();
}
const SECTIONS = { serial: 'Serial port', general: 'General', mqtt: 'MQTT', tls: 'TLS', integration: 'Integration', other: 'Other' };
async function loadConfig() {
	const r = await api('/api/config');
	if (page !== 'config' || r.status === 401) return;
	const d = obj(r.data) || {};
	const items = Array.isArray(d.items) ? d.items : [];
	const box = $('cfg');
	box.textContent = '';
	$('cfg-path').textContent = d.path && d.source === 'ok' ? 'Read-only, as loaded from ' + d.path + '.' : '';
	const why = r.status === 501 || r.status === 404 ? 'Not available on this firmware.'
		: r.status !== 200 ? 'Settings unavailable: ' + errCode(r)
		: d.source === 'missing' ? 'The collector has not published its settings yet.'
		: d.source !== 'ok' ? 'The published settings could not be read.'
		: !items.length ? 'The collector published no settings.' : '';
	if (why) { box.appendChild(el('p', 'empty', why)); return; }
	const groups = new Map();
	for (const it of items) {
		const s = SECTIONS[it.section] || it.section;
		if (!groups.has(s)) groups.set(s, []);
		groups.get(s).push(it);
	}
	for (const [name, list] of groups) {
		const card = el('section', 'card');
		const dl = el('dl', 'kv');
		card.append(el('h2', null, name), dl);
		for (const it of list) {
			const dd = el('dd', 'm');
			put(dd, it.secret ? el('span', 'chip', '•••••• secret') : it.value);
			dl.append(el('dt', 'm', it.key), dd);
		}
		box.appendChild(card);
	}
	filterCfg();
}
function filterCfg() {
	const q = $('cfg-filter').value.trim().toLowerCase();
	for (const card of $$('#cfg .card')) {
		const sec = card.firstChild.textContent.toLowerCase().includes(q);
		let any = false;
		for (const dt of card.querySelectorAll('dt')) {
			const hit = !q || sec || (dt.textContent + ' ' + dt.nextSibling.textContent).toLowerCase().includes(q);
			dt.hidden = dt.nextSibling.hidden = !hit;
			any = any || hit;
		}
		card.hidden = !any;
	}
}
const LOADERS = { status: loadStatus, access: loadAccess, network: loadNetwork, mqtt: loadMqtt, update: () => (loadBase(), loadUpdate()), config: () => (loadLed(), loadConfig()) };
function on(id, type, fn) {
	const e = $(id);
	e.addEventListener(type, async (ev) => {
		if (type === 'submit') ev.preventDefault();
		if (e.dataset.busy) return;
		const b = type === 'submit' ? e.querySelector('button:not([type=button])') : e;
		e.dataset.busy = '1';
		if (b) b.classList.add('busy');
		try { await fn(ev, e); } finally {
			delete e.dataset.busy;
			if (b) b.classList.remove('busy');
		}
	});
}
document.addEventListener('DOMContentLoaded', () => {
	for (const m of $$('.msg')) m.setAttribute('role', 'status');
	for (const [id, name] of [['collector', 'Collector'], ['mqtt', 'MQTT'], ['network', 'Network'],
		['update', 'Update'], ['ssh', 'SSH'], ['storage', 'Memory & storage']]) {
		const t = el('article', 'tile');
		const h = el('div', 'th');
		t.id = 't-' + id;
		h.append(el('h2', null, name), el('span', 'pill'));
		t.append(h, el(id === 'storage' ? 'div' : 'p', 'tv'), el('p', 'ts'));
		$('tiles').appendChild(t);
	}
	document.addEventListener('click', navigate);
	window.addEventListener('popstate', () => route(false));
	document.addEventListener('visibilitychange', () => {
		if (!document.hidden && pollWanted && !pollTimer && page === 'update') loadUpdate();
	});
	on('boot-retry', 'click', boot);
	on('login-form', 'submit', doLogin);
	on('pw-form', 'submit', pwAsk);
	on('pw-open', 'click', () => pwView('pw-form'));
	on('pw-back', 'click', () => pwView('login-form'));
	on('logout', 'click', doLogout);
	on('refresh', 'click', loadStatus);
	$('log-filter').addEventListener('input', filterLog);
	$('cfg-filter').addEventListener('input', filterCfg);
	$('theme').value = themeNow;
	$('theme').addEventListener('change', (e) => theme(e.target.value));
	on('restart-app', 'click', () => helperOp('/api/restart-app', 'Restart the collector?',
		'Heat pump readings pause for a few seconds.', 'Restart', 'Collector restart requested.'));
	on('reboot', 'click', () => helperOp('/api/reboot', 'Reboot the device?',
		'Everything goes away for about a minute.', 'Reboot device', 'Reboot requested; back in about a minute.'));
	on('password-form', 'submit', changePassword);
	$('export-cert').addEventListener('click', () => location.assign('/api/cert'));
	on('ap-stop-form', 'submit', stopAp);
	on('cred-rotate-form', 'submit', rotateCredential);
	on('ssh-form', 'submit', (ev, f) => sshReq('add', { key: f.key.value }));
	on('reset-form', 'submit', factoryReset);
	$('protocol').addEventListener('change', showStatic);
	on('network-form', 'submit', applyNetwork);
	on('confirm-form', 'submit', confirmTxn);
	on('revert-network-form', 'submit', revertTxn('network', 'network-note', loadNetwork));
	on('revert-mqtt-form', 'submit', revertTxn('mqtt', 'revert-note', loadMqtt));
	on('mqtt-form', 'submit', applyMqtt);
	on('led-form', 'submit', applyLed);
	on('upload-form', 'submit', uploadBundle);
	on('approve', 'click', approveUpdate);
	on('discard', 'click', discardUpdate);
	on('check', 'click', checkReleases);
	on('restore-form', 'submit', restoreFactory);
	on('base-commit', 'click', commitBase);
	setInterval(tickBase, 1000);
	boot();
});
