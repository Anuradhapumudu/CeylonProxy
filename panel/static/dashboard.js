'use strict';

const byId = id => document.getElementById(id);
const titles = {dashboard: 'Dashboard', inbounds: 'Inbounds', speedtest: 'Speed Test',
    logs: 'Xray Logs', isbtv: 'SponsorBlock TV', ssl: 'SSL Certificates', settings: 'Settings'};
let currentTab;
let toastTimer;

function toast(message, type = 'success') {
    const el = byId('toast');
    // A native modal makes everything outside it inert, including live regions.
    (document.querySelector('dialog[open]') || document.body).append(el);
    el.textContent = message;
    el.className = 'toast show ' + type;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.className = 'toast', type === 'error' ? 8000 : 3500);
}

async function api(url, options = {}) {
    const {silent, ...opts} = options;
    try {
        const response = await fetch(url, {cache: 'no-store', headers: {'Content-Type': 'application/json'}, ...opts});
        if (response.status === 401) {
            location.assign('/login');
            return null;
        }
        const data = await response.json();
        if (!response.ok && data.success !== false) throw Error('Unexpected server response');
        if (data.saved && !data.success) {
            closeAllModals();
            if (currentTab === 'inbounds') loadInbounds();
        }
        return data;
    } catch (error) {
        if (!silent && error.name !== 'AbortError') toast('Could not reach the panel. Try again.', 'error');
        return null;
    }
}

function openModal(id) {
    const dialog = byId(id);
    dialog.showModal();
    dialog.querySelector('input:not([type=hidden]), select, textarea')?.focus();
}

function closeAllModals() {
    document.querySelector('dialog[open]')?.close();
}

document.querySelectorAll('dialog').forEach(dialog => {
    dialog.addEventListener('close', () => {
        if (dialog.contains(byId('toast'))) document.body.append(byId('toast'));
    });
    dialog.addEventListener('click', event => {
        if (event.target !== dialog) return;
        const box = dialog.getBoundingClientRect();
        if (event.clientX < box.left || event.clientX > box.right ||
            event.clientY < box.top || event.clientY > box.bottom) dialog.close();
    });
    dialog.addEventListener('keydown', event => {
        if (event.key === 'Enter' && event.target.matches('input')) {
            event.preventDefault();
            dialog.querySelector('.modal-footer button:last-child')?.click();
        }
    });
});

function validFields(id) {
    return [...byId(id).querySelectorAll('input')].every(input => input.reportValidity());
}

const mobile = matchMedia('(max-width: 850px)');
function toggleSidebar(open) {
    const show = open && mobile.matches;
    byId('menu').setAttribute('aria-expanded', String(show));
    byId('sidebar').classList.toggle('open', show);
    byId('scrim').hidden = !show;
    byId('main').inert = show;
    if (show) byId('sidebar').querySelector('[aria-current]')?.focus();
    else if (mobile.matches) byId('menu').focus();
}
mobile.addEventListener('change', () => toggleSidebar(false));
document.addEventListener('keydown', event => {
    if (event.key === 'Escape' && !byId('scrim').hidden) toggleSidebar(false);
});
document.querySelector('nav').addEventListener('click', event => {
    if (event.target.closest('a') && mobile.matches) toggleSidebar(false);
});

function switchTab() {
    const hash = location.hash.slice(1);
    const tab = Object.hasOwn(titles, hash) ? hash : 'dashboard';
    if (currentTab === tab) return;
    const first = !currentTab;
    currentTab = tab;
    closeAllModals();
    document.querySelectorAll('.tab-content').forEach(t => t.classList.toggle('active', t.id === 'tab-' + tab));
    document.querySelectorAll('[data-tab]').forEach(link => {
        if (link.dataset.tab === tab) link.setAttribute('aria-current', 'page');
        else link.removeAttribute('aria-current');
    });
    byId('pageTitle').textContent = titles[tab];
    document.title = titles[tab] + ' · CeylonProxy';
    byId('refreshGroup').hidden = tab !== 'dashboard';
    if (!first) {
        window.scrollTo(0, 0);
        byId('pageTitle').focus({preventScroll: true});
    }
    if (tab === 'inbounds') loadInbounds();
    if (tab === 'settings') { loadSettings(); loadSystemInfo(); loadServiceStatus(); }
    if (tab === 'ssl') loadSSLInfo();
    if (tab === 'isbtv') loadISBTV();
    refreshTab();
}

// One visible view owns the timer. Never queue the next poll until the last one settles.
let timer, poll;
function stopPolling() {
    clearTimeout(timer);
    poll?.abort();
    poll = null;
}

async function refreshTab() {
    stopPolling();
    if (document.hidden) return;
    const tab = currentTab;
    const controller = new AbortController();
    poll = controller;
    const {signal} = controller;
    const deadline = setTimeout(() => controller.abort(), 12000);
    let delay = 0;
    try {
        if (tab === 'dashboard' && !vpnBusy) {
            byId('refreshBtn').disabled = true;
            const data = await api('/api/stats', {signal, silent: true});
            if (poll !== controller) return;
            displayStats(data);
            delay = data && data.interface && data.traffic?.length < 2 ? 5000 : 10000;
        } else if (tab === 'logs' && !_logPaused) {
            await loadLogs(controller);
            delay = 3000;
        } else if (tab === 'isbtv' && !isbtvLogsPaused) {
            await loadISBTVLogs(controller);
            delay = 3000;
        } else if (tab === 'speedtest' && !startingTest) {
            const data = await api('/api/speedtest/status', {signal, silent: true});
            if (poll !== controller) return;
            showTestStatus(data);
            if (data?.running || !data) delay = data ? 2000 : 5000;
        }
    } finally {
        clearTimeout(deadline);
        if (poll === controller) {
            byId('refreshBtn').disabled = vpnBusy;
            if (delay && !document.hidden) timer = setTimeout(refreshTab, delay);
        }
    }
}
document.addEventListener('visibilitychange', refreshTab);
window.addEventListener('hashchange', switchTab);

let vpnBusy = false;
let traffic = [];
function displayStats(data) {
    const status = byId('vpnStatusText');
    const toggle = byId('vpnToggle');
    const error = byId('statsError');
    const fresh = byId('freshness');
    const failed = !data || data.success === false;
    error.hidden = !failed && !data.error;
    error.textContent = failed ? 'Updates interrupted. Values may be stale. Retrying automatically…' : data.error || '';
    fresh.classList.toggle('live', !failed && !data.error);
    fresh.textContent = failed ? 'Offline' : data.error ? 'Partial data' : 'Live';
    toggle.disabled = failed || !['UP', 'DOWN'].includes(data.wg_status);
    if (failed) {
        status.textContent = 'Status unknown';
        status.className = 'badge';
        byId('vpnCard').classList.remove('connected');
        byId('vpnIcon').className = 'bi bi-shield';
        return;
    }
    const up = data.wg_status === 'UP';
    toggle.checked = up;
    byId('vpnCard').classList.toggle('connected', up);
    byId('vpnIcon').className = 'bi bi-' + (up ? 'shield-check' : 'shield');
    status.textContent = toggle.disabled ? 'Unavailable' : up ? 'Interface up' : 'Disconnected';
    status.className = 'badge' + (up ? ' badge-green' : '');
    const ip = up ? data.tunnel_ip : data.public_ip;
    byId('vpnIP').textContent = toggle.disabled ? 'Cannot read WireGuard status' :
        (up ? 'Tunnel IP  ' : 'Public IP  ') + (ip ?? 'Checking…');
    for (const name of ['Cpu', 'Mem', 'Disk']) {
        const key = name.toLowerCase();
        const percent = data[key + '_pct'];
        byId('stat' + name + 'Pct').textContent = percent == null ? '—' : percent + '%';
        const bar = byId(name + 'Bar');
        bar.style.width = (percent ?? 0) + '%';
        bar.classList.toggle('high', percent >= 90);
        const detail = name === 'Cpu' ? (data.load ? 'Load ' + data.load : '—') :
            data[key + '_total'] ? formatBytes(data[key + '_used']) + ' / ' + formatBytes(data[key + '_total']) : '—';
        byId('stat' + name + 'Detail').textContent = detail;
    }
    const xray = byId('statXray');
    xray.textContent = data.xray_status?.toLowerCase() || 'unknown';
    xray.className = 'badge ' + (data.xray_status === 'ACTIVE' ? 'badge-green' : 'badge-red');
    byId('statConns').textContent = data.active_connections ?? '—';
    byId('statIP').textContent = data.public_ip ?? 'Checking…';
    byId('statUptime').textContent = data.uptime || '—';
    byId('statTransfer').textContent = data.wg_transfer?.replace(' received, ', ' ↓ · ').replace(' sent', ' ↑') || '—';
    byId('statHandshake').textContent = data.wg_handshake || '—';
    traffic = data.traffic || [];
    byId('chartHint').textContent = data.interface || traffic.length
        ? 'Collecting traffic samples…' : 'Network counters unavailable';
    drawTraffic();
}

async function toggleVPN() {
    const toggle = byId('vpnToggle');
    if (!toggle.checked && !confirm('Disconnect WireGuard? This changes routing and restarts Xray.')) {
        toggle.checked = true;
        return;
    }
    stopPolling();
    vpnBusy = toggle.disabled = byId('refreshBtn').disabled = true;
    byId('vpnStatusText').textContent = toggle.checked ? 'Connecting…' : 'Disconnecting…';
    const res = await api('/api/vpn/toggle', {method: 'POST'});
    toast(res?.msg || 'Unable to confirm the change.', res?.success ? 'success' : 'error');
    byId('vpnStatusText').textContent = 'Checking…';
    vpnBusy = false;
    if (currentTab === 'dashboard') refreshTab();
}

function drawTraffic() {
    const plot = byId('plot');
    if (!plot.clientWidth) return;
    const svg = byId('trafficChart');
    const tip = byId('chartTip');
    const latest = traffic.at(-1);
    const seconds = Number(byId('chartWindow').value);
    const points = traffic.filter(p => p[0] > latest[0] - seconds);
    const format = n => n == null ? '—' : n.toFixed(n >= 100 ? 1 : 2);
    byId('rx').textContent = format(latest?.[1]);
    byId('tx').textContent = format(latest?.[2]);
    byId('chartHint').hidden = points.length > 1;
    tip.hidden = true;
    const width = plot.clientWidth, height = plot.clientHeight;
    const left = 42, right = width - 8, bottom = height - 28;
    const peak = Math.max(0.01, ...points.flatMap(p => p.slice(1)));
    const factor = 10 ** Math.floor(Math.log10(peak));
    const scale = ([1, 2, 4, 6, 8, 10].find(v => v * factor >= peak) || 10) * factor;
    const start = latest?.[0] - seconds;
    const x = time => left + (right - left) * (time - start) / seconds;
    const y = value => bottom - (bottom - 10) * value / scale;
    const grid = [];
    for (let i = 0; i <= 4; i++) {
        const value = scale * i / 4, row = y(value);
        grid.push(`<line x1="${left}" x2="${right}" y1="${row}" y2="${row}" stroke="var(--border)" stroke-dasharray="4 4"/>
            <text x="${left-10}" y="${row+4}" text-anchor="end">${+value.toPrecision(3)}</text>`);
    }
    const ticks = width < 430 ? 2 : 5;
    for (let i = 0; i <= ticks; i++) {
        const t = seconds * (ticks - i) / ticks;
        const label = !t ? 'Now' : (t % 60 ? t + 's' : t / 60 + 'm') + ' ago';
        grid.push(`<text x="${left+(right-left)*i/ticks}" y="${height-3}" text-anchor="${!i?'start':i===ticks?'end':'middle'}">${label}</text>`);
    }
    const lines = points.length < 2 ? [] : ['#42dfbd', '#8c9bff'].map((color, index) => {
        const coords = points.map(p => [x(p[0]), y(p[index+1])]);
        const path = 'M' + coords.join(' L');
        return `<defs><linearGradient id="area${index}" x1="0" y1="0" x2="0" y2="1">
            <stop stop-color="${color}" stop-opacity=".22"/><stop offset="1" stop-color="${color}" stop-opacity=".01"/>
            </linearGradient></defs>
            <path d="${path} V${bottom} H${coords[0][0]} Z" fill="url(#area${index})"/>
            <path d="${path}" stroke="${color}" stroke-width="2.3" stroke-linejoin="round" fill="none"/>
            <circle cx="${right}" cy="${coords.at(-1)[1]}" r="3.5" fill="${color}"/>`;
    });
    svg.innerHTML = grid.join('') + lines.join('');
    svg.onpointermove = event => {
        if (points.length < 2) return;
        const offset = event.clientX - svg.getBoundingClientRect().left;
        const closest = points.reduce((a,b) => Math.abs(x(a[0])-offset) < Math.abs(x(b[0])-offset) ? a : b);
        tip.textContent = new Date(closest[0]*1000).toLocaleTimeString() + ' · ↓ ' + format(closest[1]) + ' ↑ ' + format(closest[2]) + ' Mbps';
        tip.hidden = false;
        tip.style.left = Math.max(0, Math.min(width-tip.offsetWidth, offset-tip.offsetWidth/2)) + 'px';
    };
    svg.onpointerleave = () => tip.hidden = true;
}

let qrModule;
async function generateQR(text, container) {
    container.textContent = 'Generating QR code…';
    try {
        qrModule ??= import('./vendor/qrcode.min.js');
        const {default: qrcode} = await qrModule;
        const qr = qrcode(0, 'M');
        qr.addData(text);
        qr.make();
        container.innerHTML = qr.createSvgTag({cellSize: 4, margin: 16, scalable: true});
    } catch {
        qrModule = null;
        container.textContent = 'QR code unavailable. Use the link below.';
    }
}

async function copyText(text) {
    try {
        await navigator.clipboard.writeText(text);
        toast('Link copied');
    } catch {
        if (!document.querySelector('dialog[open]')) {
            byId('shareJson').hidden = true;
            byId('shareLink').value = text;
            generateQR(text, byId('shareLinkQR'));
            openModal('linkModal');
        }
        document.querySelector('dialog[open] textarea').select();
        toast('Clipboard unavailable. Copy the selected link manually.', 'error');
    }
}

let inbounds = [], filtered = [], page = 0;
let inboundRequest;
const collapsed = new Set();
const pageSize = 10;

async function loadInbounds() {
    if (currentTab !== 'inbounds') return;
    inboundRequest?.abort();
    const request = new AbortController();
    inboundRequest = request;
    const list = byId('inboundsList');
    list.setAttribute('aria-busy', 'true');
    if (!list.childElementCount) list.textContent = 'Loading inbounds…';
    const data = await api('/api/inbounds?view=panel', {signal: request.signal});
    if (request.signal.aborted) return;
    list.removeAttribute('aria-busy');
    if (!data?.success) {
        list.innerHTML = '<div class="empty">Could not load inbounds. <button class="btn btn-secondary" onclick="loadInbounds()">Retry</button></div>';
        byId('pager').hidden = true;
        return;
    }
    inbounds = data.inbounds;
    filterInbounds(false);
}

function filterInbounds(reset = true) {
    const keyword = byId('inboundSearch').value.trim().toLowerCase();
    filtered = inbounds.flatMap(ib => {
        if (!keyword || [ib.remark, ib.sni, ib.port, ib.protocol].join(' ').toLowerCase().includes(keyword)) return [ib];
        const clients = ib.clients.filter(c => c.email.toLowerCase().includes(keyword));
        return clients.length ? [{...ib, clients}] : [];
    });
    if (reset) page = 0;
    renderInbounds();
}

function renderInbounds(step = 0) {
    const pages = Math.ceil(filtered.length / pageSize);
    page = Math.max(0, Math.min(pages - 1, page + step));
    byId('prevPage').disabled = page === 0;
    byId('nextPage').disabled = page + 1 >= pages;
    byId('pager').hidden = pages <= 1;
    byId('pageNumber').textContent = (page+1) + ' of ' + pages;
    const list = byId('inboundsList');
    if (!filtered.length) {
        list.innerHTML = inbounds.length
            ? '<div class="empty">No matches. Try another name, port or client.</div>'
            : '<div class="empty"><h2>No inbounds yet</h2>Use Quick Create to add an inbound and its first client.</div>';
        return;
    }
    list.innerHTML = filtered.slice(page*pageSize, (page+1)*pageSize).map(ib => {
        const name = escHtml(ib.remark || 'Unnamed inbound');
        const open = !collapsed.has(ib.id);
        return `<section class="inbound-card card">
            <div class="inbound-header">
                <button class="inbound-meta" aria-expanded="${open}" aria-controls="clients-${ib.id}" onclick="expandInbound(this, ${ib.id})">
                    <span class="inbound-name">
                        <i class="bi bi-chevron-down"></i>${name}
                        <span class="badge">${escHtml(ib.protocol.toUpperCase())} · ${escHtml((ib.transport || 'tcp').toUpperCase())}</span>
                        ${ib.profile === 'throughput' ? '<span class="badge badge-green">Throughput</span>' : ''}
                        ${ib.enable ? '' : '<span class="badge badge-red">Disabled</span>'}
                    </span>
                    <span class="inbound-details">Port ${ib.port} · ${ib.sni ? escHtml(ib.sni) + ' · ' : ''}
                        ${ib.client_count} client${ib.client_count === 1 ? '' : 's'} · ${timeAgo(ib.created_at)}</span>
                </button>
                <div class="inbound-actions">
                    <button class="btn btn-sm btn-secondary" onclick="showAddClient(${ib.id})"><i class="bi bi-person-plus"></i>Add client</button>
                    <button class="icon-btn" title="Edit inbound" onclick="editInbound(${ib.id})"><i class="bi bi-pencil"></i></button>
                    <button class="icon-btn danger" title="Delete inbound" data-name="${name}" onclick="deleteInbound(${ib.id}, this.dataset.name)"><i class="bi bi-trash3"></i></button>
                </div>
            </div>
            <div id="clients-${ib.id}" ${open ? '' : 'hidden'}></div>
        </section>`;
    }).join('');
    for (const ib of filtered.slice(page*pageSize, (page+1)*pageSize)) {
        if (!collapsed.has(ib.id)) renderClients(ib.id);
    }
    if (step) byId('inboundSearch').focus();
}

function expandInbound(button, id) {
    const body = byId('clients-' + id);
    body.hidden = !body.hidden;
    button.setAttribute('aria-expanded', String(!body.hidden));
    if (body.hidden) collapsed.add(id);
    else {
        collapsed.delete(id);
        if (!body.hasChildNodes()) renderClients(id);
    }
}

function renderClients(id, start = 0) {
    const clients = filtered.find(i => i.id === id).clients;
    const body = byId('clients-' + id);
    const end = start + 25;
    body.querySelector('.more')?.remove();
    if (!clients.length) body.innerHTML = '<div class="client-row">No clients yet</div>';
    body.insertAdjacentHTML('beforeend', clients.slice(start, end).map(c => `
        <div class="client-row">
            <div class="client-info">
                <strong>${escHtml(c.email || 'Unnamed client')}</strong>
                ${c.enable ? '' : '<span class="badge badge-red">Paused</span>'}
                <div class="client-meta">↑ ${formatBytes(c.upload)} · ↓ ${formatBytes(c.download)} · ${timeAgo(c.created_at)}
                    ${c.expiry_time > 0 ? ' · Expires ' + new Date(c.expiry_time).toLocaleDateString() : ''}
                </div>
            </div>
            <div class="client-actions">
                <button class="icon-btn" title="QR and link" onclick="getShareLink(${c.id})"><i class="bi bi-qr-code"></i></button>
                <button class="icon-btn" title="Copy link" onclick="copyClientLink(${c.id})"><i class="bi bi-clipboard"></i></button>
                <button class="icon-btn" title="${c.enable ? 'Pause' : 'Enable'} client" onclick="toggleClient(${c.id}, this)"><i class="bi bi-${c.enable ? 'pause-circle' : 'play-circle'}"></i></button>
                <button class="icon-btn danger" title="Delete client" data-name="${escHtml(c.email)}" onclick="deleteClient(${c.id}, this.dataset.name)"><i class="bi bi-trash3"></i></button>
            </div>
        </div>`).join(''));
    if (end < clients.length) body.insertAdjacentHTML('beforeend',
        `<button class="btn btn-secondary more" onclick="renderClients(${id}, ${end})">Show more · ${clients.length - end} remaining</button>`);
}

let startingTest = false;
async function runSpeedtest() {
    stopPolling();
    startingTest = true;
    showTestStatus({running: true});
    const res = await api('/api/speedtest', {method:'POST'});
    startingTest = false;
    if (!res?.success && !res?.running) toast(res?.msg || 'Could not start the test', 'error');
    if (currentTab === 'speedtest') refreshTab();
}

function showTestStatus(data) {
    const btn = byId('speedtestBtn'), hint = byId('speedtestHint');
    const value = byId('gaugeValue'), result = data?.result;
    btn.disabled = !data || !!data.running;
    byId('speedtestResults').style.display = 'none';
    byId('gaugeCircle').style.strokeDashoffset = 534;
    byId('speedGauge').classList.toggle('running', !!data?.running);
    value.textContent = '—';
    btn.textContent = result ? 'Run again' : 'Run Speed Test';
    if (!data) {
        hint.textContent = 'Could not check test status. Retrying…';
    } else if (data.running) {
        btn.textContent = 'Testing…';
        hint.textContent = 'Testing server latency, download and upload. You can leave this tab.';
        value.textContent = '…';
    } else if (result?.status === 'completed') {
        byId('gaugeCircle').style.strokeDashoffset = 0;
        value.textContent = byId('dlSpeed').textContent = result.download_mbps;
        byId('ulSpeed').textContent = result.upload_mbps;
        byId('pingValue').textContent = result.ping_ms >= 0 ? result.ping_ms.toFixed(1) : '—';
        byId('speedtestResults').style.display = 'grid';
        hint.textContent = 'Last server test · ' + result.completed_at?.slice(0, 19).replace('T', ' ') + ' · 27 MB per test';
    } else if (result?.status === 'error') {
        hint.textContent = result.error || 'Test failed. Try again.';
    } else {
        hint.textContent = 'Measures this server’s connection to Cloudflare. Uses about 27 MB per test.';
    }
}

function changeLogType() {
    _logRawContent = '';
    byId('logContent').textContent = _logPaused ? 'Resume to load this log.' : 'Loading…';
    refreshTab();
}

async function loadLogs(controller) {
    const logType = byId('logType').value;
    const res = await api(`/api/xray/logs?type=${logType}&lines=150`, {signal: controller.signal, silent: true});
    if (poll !== controller) return;
    byId('liveText').textContent = res?.success ? 'Live' : 'Retrying…';
    if (res?.success) {
        const text = res.logs || 'No logs available';
        if (_logRawContent !== text) {
            _logRawContent = text;
            filterLogs();
        }
    }
}

async function loadISBTVLogs(controller) {
    const data = await api('/api/isbtv/logs?lines=150', {signal: controller.signal, silent: true});
    if (poll !== controller) return;
    byId('tvLiveText').textContent = data?.success ? 'Live' : 'Retrying…';
    if (!data?.success) return;
    isbtvRawLogs = data.logs || [];
    filterISBTVLogs();
}

function timeAgo(dateStr) {
    if (!dateStr) return '—';
    const date = new Date(dateStr + (dateStr.includes('Z') ? '' : 'Z'));
    const diffMs = new Date() - date;
    const m = Math.floor(diffMs / 60000);
    if (m < 1) return 'Just now';
    if (m < 60) return `${m}m ago`;
    const h = Math.floor(m / 60);
    if (h < 24) return `${h}h ago`;
    const d = Math.floor(h / 24);
    if (d < 30) return `${d}d ago`;
    return date.toLocaleDateString();
}

function formatBytes(bytes) {
    if (!bytes || bytes === 0) return '0 B';
    const k = 1024, sizes = ['B', 'KiB', 'MiB', 'GiB', 'TiB', 'PiB'];
    const i = Math.min(sizes.length - 1, Math.floor(Math.log(bytes) / Math.log(k)));
    return parseFloat((bytes / Math.pow(k, i)).toFixed(1)) + ' ' + sizes[i];
}
// ─── Quick Create ───────────────────────────────────────────────
function updateProfile(prefix, initial = null) {
    const select = byId(prefix + 'Profile');
    const inbound = prefix === 'ib' && inbounds.find(i => i.id === Number(byId('editInboundId').value));
    const isVless = byId(prefix + 'Protocol').value === 'vless';
    const tcp = byId(prefix + 'Transport').value === 'tcp';
    const customCert = prefix === 'ib' && byId('ibCert').value.trim() && byId('ibKey').value.trim();
    const tls = byId('main').dataset.tlsReady === 'yes' || customCert;
    const available = tcp && tls && (!inbound || inbound.tls_type === 'tls');
    select.options[1].disabled = !available;
    select.options[1].textContent = isVless ? 'Throughput · VLESS Vision' : 'Throughput · Trojan TLS';
    if (initial !== null) select.value = initial;
    if (!available) select.value = 'standard';
    const hint = byId(prefix + 'Hint');
    if (inbound && inbound.tls_type !== 'tls') {
        hint.textContent = inbound.tls_type === 'reality' ? 'This REALITY inbound already uses Vision.' : 'Throughput requires TLS.';
    } else if (!tls) {
        hint.textContent = 'No TLS certificate configured. Set one up in SSL Certs to enable Throughput. Standard will use unencrypted transport.';
    } else if (!tcp) {
        hint.textContent = 'Select TCP to use the Throughput profile.';
    } else if (select.value === 'standard') {
        hint.textContent = 'Use Standard for older clients or to compare transfer speeds.';
    } else {
        hint.textContent = isVless ? 'Requires a Vision-compatible client. Use the name on your TLS certificate.'
            : 'Uses TCP and TLS. Download the Xray JSON to enable TLS session resumption on both ends.';
    }
}

for (const prefix of ['qc', 'ib']) {
    for (const field of ['Profile', 'Transport', 'Protocol']) {
        byId(prefix + field).addEventListener('change', () => updateProfile(prefix));
    }
}
for (const field of ['ibCert', 'ibKey']) {
    byId(field).addEventListener('input', () => updateProfile('ib'));
}

function setClientDownload(id, profile, clientId) {
    const link = byId(id);
    link.hidden = profile !== 'throughput';
    if (!link.hidden) link.href = '/api/clients/' + clientId + '/xray.json';
    else link.removeAttribute('href');
}

function showQuickCreate() {
    byId('qcRemark').value = '';
    byId('qcProtocol').value = 'vless';
    byId('qcPort').value = '443';
    byId('qcTransport').value = 'tcp';
    byId('qcSNI').value = byId('main').dataset.domain;
    byId('qcEmail').value = '';
    byId('qcGB').value = '0';
    byId('qcExpiry').value = '0';
    updateProfile('qc', 'throughput');
    openModal('quickModal');
}

async function quickCreate() {
    if (!validFields('quickModal')) return;
    const btn = byId('qcBtn');
    btn.disabled = true; btn.innerHTML = '<i class="bi bi-hourglass-split"></i> Creating...';
    const body = {
        remark: byId('qcRemark').value || undefined,
        protocol: byId('qcProtocol').value,
        profile: byId('qcProfile').value,
        port: byId('qcPort').value,
        transport: byId('qcTransport').value,
        sni: byId('qcSNI').value,
        email: byId('qcEmail').value || undefined,
        total_gb: byId('qcGB').value,
        expiry_days: byId('qcExpiry').value
    };
    const res = await api('/api/quick-create', {method:'POST', body:JSON.stringify(body)});
    btn.disabled = false; btn.innerHTML = '<i class="bi bi-lightning-charge-fill"></i> Create & Get Link';
    if (res?.success) {
        closeAllModals();
        byId('resultMsg').textContent = res.msg;
        byId('resultLink').value = res.link;
        generateQR(res.link, byId('qrContainer'));
        setClientDownload('resultJson', res.profile, res.client_row_id);
        openModal('resultModal');
        loadInbounds();
    } else { toast(res?.msg || 'Error', 'error'); }
}

function copyResultLink() {
    const el = byId('resultLink'); el.select();
    copyText(el.value);
}

// ─── Inbound CRUD ───────────────────────────────────────────────
function showCreateInbound() {
    byId('editInboundId').value = '';
    byId('modalTitle').innerHTML = '<i class="bi bi-plus-circle"></i> New Inbound';
    byId('ibRemark').value = '';
    byId('ibProtocol').value = 'vless';
    byId('ibPort').value = '443';
    byId('ibTransport').value = 'tcp';
    byId('ibSNI').value = byId('main').dataset.domain;
    byId('ibCert').value = '';
    byId('ibKey').value = '';
    updateProfile('ib', 'throughput');
    openModal('inboundModal');
}

function editInbound(id) {
    const ib = inbounds.find(i => i.id === id);
    if (!ib) return;
    byId('editInboundId').value = id;
    byId('modalTitle').innerHTML = '<i class="bi bi-pencil-square"></i> Edit Inbound';
    byId('ibRemark').value = ib.remark;
    byId('ibProtocol').value = ib.protocol;
    byId('ibPort').value = ib.port;
    const transport = byId('ibTransport');
    if (![...transport.options].some(o => o.value === ib.transport) && ib.transport) {
        transport.add(new Option(ib.transport, ib.transport));
    }
    transport.value = ib.transport || 'tcp';
    byId('ibSNI').value = ib.sni;
    byId('ibCert').value = ib.cert_path;
    byId('ibKey').value = ib.key_path;
    updateProfile('ib', ib.profile);
    openModal('inboundModal');
}

async function saveInbound() {
    if (!validFields('inboundModal')) return;
    const id = byId('editInboundId').value;
    const body = {
        remark: byId('ibRemark').value,
        protocol: byId('ibProtocol').value,
        profile: byId('ibProfile').value,
        port: byId('ibPort').value,
        transport: byId('ibTransport').value,
        sni: byId('ibSNI').value,
        cert_path: byId('ibCert').value,
        key_path: byId('ibKey').value,
        enable: inbounds.find(i => i.id === Number(id))?.enable ?? 1
    };
    const old = inbounds.find(i => i.id === Number(id));
    if (old?.client_count && body.profile !== old.profile &&
        !confirm('Changing the connection profile affects all clients on this inbound. Re-import their links after saving. Continue?')) return;
    const button = byId('inboundModal').querySelector('.btn-primary');
    button.disabled = true;
    const res = id
        ? await api(`/api/inbounds/${id}`, {method:'PUT', body:JSON.stringify(body)})
        : await api('/api/inbounds', {method:'POST', body:JSON.stringify(body)});
    button.disabled = false;
    if (res?.success) { toast(res.msg); closeAllModals(); loadInbounds(); }
    else { toast(res?.msg || 'Error', 'error'); }
}

async function deleteInbound(id, name) {
    if (!confirm(`Delete inbound "${name}" and all its clients?`)) return;
    const res = await api(`/api/inbounds/${id}`, {method:'DELETE'});
    if (res?.success) { toast('Deleted'); loadInbounds(); }
    else toast(res?.msg || 'Delete failed', 'error');
}

function showAddClient(inboundId) {
    byId('clientInboundId').value = inboundId;
    byId('clEmail').value = '';
    byId('clGB').value = '0';
    byId('clExpiry').value = '0';
    openModal('clientModal');
}

async function saveClient() {
    if (!validFields('clientModal')) return;
    const body = {
        inbound_id: byId('clientInboundId').value,
        email: byId('clEmail').value,
        total_gb: byId('clGB').value,
        expiry_days: byId('clExpiry').value
    };
    const button = byId('clientModal').querySelector('.btn-primary');
    button.disabled = true;
    const res = await api('/api/clients', {method:'POST', body:JSON.stringify(body)});
    button.disabled = false;
    if (res?.success) { toast('Client added'); closeAllModals(); loadInbounds(); }
    else { toast(res?.msg || 'Error', 'error'); }
}

async function deleteClient(id, email) {
    if (!confirm(`Delete client "${email}"?`)) return;
    const res = await api(`/api/clients/${id}`, {method:'DELETE'});
    if (res?.success) { toast('Client deleted'); loadInbounds(); }
    else toast(res?.msg || 'Delete failed', 'error');
}

async function toggleClient(id, button) {
    button.disabled = true;
    const res = await api(`/api/clients/${id}/toggle`, {method:'POST'});
    button.disabled = false;
    if (res?.success) loadInbounds();
    else toast(res?.msg || 'Could not update the client', 'error');
}

async function getShareLink(clientId) {
    const res = await api(`/api/clients/${clientId}/link`);
    if (res?.success) {
        setClientDownload('shareJson', res.profile, clientId);
        byId('shareLink').value = res.link;
        generateQR(res.link, byId('shareLinkQR'));
        openModal('linkModal');
    } else { toast(res?.msg || 'Error', 'error'); }
}

function copyLink() {
    const el = byId('shareLink'); el.select();
    copyText(el.value);
}

async function copyClientLink(clientId) {
    const res = await api(`/api/clients/${clientId}/link`);
    if (res?.success) {
        copyText(res.link);
    } else toast(res?.msg || 'Could not load the link', 'error');
}
// ─── Logs ───────────────────────────────────────────────────────
let _logRawContent = '';
let _logPaused = false;

function filterLogs() {
    const search = (byId('logSearch')?.value || '').toLowerCase();
    const content = byId('logContent');
    const viewer = byId('logViewer');
    const wasAtBottom = viewer.scrollTop + viewer.clientHeight >= viewer.scrollHeight - 50;
    if (search) {
        const lines = _logRawContent.split('\n').filter(l => l.toLowerCase().includes(search));
        content.textContent = lines.join('\n') || 'No matching logs';
    } else {
        content.textContent = _logRawContent;
    }
    if (wasAtBottom) viewer.scrollTop = viewer.scrollHeight;
}

function toggleLogPause() {
    _logPaused = !_logPaused;
    const icon = byId('logPauseIcon');
    const indicator = byId('liveIndicator');
    const text = byId('liveText');
    byId('logPauseBtn').setAttribute('aria-label', _logPaused ? 'Resume log updates' : 'Pause log updates');
    refreshTab();
    if (_logPaused) {
        icon.className = 'bi bi-play-fill';
        indicator.className = 'live-indicator paused';
        text.textContent = 'Paused';
    } else {
        icon.className = 'bi bi-pause-fill';
        indicator.className = 'live-indicator active';
        text.textContent = 'Live';

    }
}

// ─── SSL ────────────────────────────────────────────────────────
async function loadSSLInfo() {
    const data = await api('/api/settings');
    if (!data?.success) return;
    const s = data.settings;
    byId('main').dataset.domain = s.panel_domain || '';
    byId('main').dataset.tlsReady = s.panel_cert && s.panel_key ? 'yes' : 'no';
    byId('sslDomain').value = s.panel_domain || '';
    const info = byId('certInfo');
    if (s.panel_cert) {
        info.innerHTML = `<div class="cert-detail"><i class="bi bi-globe2"></i> <strong>Domain:</strong> ${escHtml(s.panel_domain)}</div><div class="cert-detail"><i class="bi bi-file-earmark-lock"></i> <strong>Cert:</strong> ${escHtml(s.panel_cert)}</div><div class="cert-detail"><i class="bi bi-key"></i> <strong>Key:</strong> ${escHtml(s.panel_key)}</div>`;
    } else { info.innerHTML = '<p class="card-desc"><i class="bi bi-info-circle"></i> No certificate configured yet</p>'; }
}

async function obtainSSL() {
    const domain = byId('sslDomain').value.trim();
    if (!domain) { toast('Enter a domain', 'error'); return; }
    const btn = byId('sslBtn');
    btn.disabled = true; btn.innerHTML = '<i class="bi bi-hourglass-split"></i> Obtaining...';
    const res = await api('/api/ssl/obtain', {method:'POST', body:JSON.stringify({domain})});
    btn.disabled = false; btn.innerHTML = '<i class="bi bi-download"></i> Obtain Certificate';
    const box = byId('sslResult'); box.style.display = 'block';
    if (res?.success) { box.className = 'result-box success'; box.innerHTML = `<i class="bi bi-check-circle-fill"></i> ${escHtml(res.msg)}`; loadSSLInfo(); }
    else { box.className = 'result-box error'; box.innerHTML = `<i class="bi bi-x-circle-fill"></i> ${escHtml(res?.msg || 'Failed')}`; }
}

// ─── Settings ───────────────────────────────────────────────────
async function loadSettings() {
    const data = await api('/api/settings');
    if (!data?.success) return;
    byId('setPanelPort').value = data.settings.panel_port || '8443';
    byId('setDns').value = data.settings.xray_dns || '1.1.1.1,8.8.8.8';
    byId('setStrategy').value = data.settings.domain_strategy || 'IPIfNonMatch';
}

async function saveSettings() {
    if (!byId('setPanelPort').reportValidity()) return;
    const body = { panel_port: byId('setPanelPort').value, xray_dns: byId('setDns').value, domain_strategy: byId('setStrategy').value };
    const res = await api('/api/settings', {method:'POST', body:JSON.stringify(body)});
    if (res?.success) toast('Settings saved');
    else toast(res?.msg || 'Settings could not be saved', 'error');
}

async function changePassword() {
    const pw = byId('newPassword').value;
    if (!byId('newPassword').reportValidity()) return;
    const res = await api('/api/password', {method:'POST', body:JSON.stringify({password: pw})});
    if (res?.success) { toast('Password changed'); byId('newPassword').value = ''; }
    else toast(res?.msg || 'Password change failed', 'error');
}

async function restartXray() {
    const res = await api('/api/xray/restart', {method:'POST'});
    if (res?.success) { toast('Xray restarted'); loadServiceStatus(); }
    else toast(res?.msg || 'Failed', 'error');
}

async function restartServer() {
    if (!confirm('⚠️ Are you sure you want to restart the server?\n\nAll connections will be dropped temporarily.\nThe panel will be unavailable for 30-60 seconds.')) return;
    const btn = byId('serverRestartBtn');
    btn.disabled = true;
    btn.innerHTML = '<i class="bi bi-hourglass-split"></i> Restarting...';
    const res = await api('/api/server/restart', {method:'POST'});
    if (res?.success) {
        toast(res.msg);
        // Show countdown overlay
        const overlay = document.createElement('div');
        overlay.style.cssText = 'position:fixed;inset:0;background:rgba(0,0,0,0.85);z-index:9999;display:flex;flex-direction:column;align-items:center;justify-content:center;color:#fff;font-family:inherit';
        let countdown = 45;
        overlay.innerHTML = `<i class="bi bi-arrow-clockwise" style="font-size:3rem;animation:spin 1s linear infinite"></i><h2 style="margin:1rem 0 0.5rem">Server Restarting</h2><p id="rebootCountdown">Reconnecting in ${countdown}s...</p>`;
        document.body.appendChild(overlay);
        const timer = setInterval(() => {
            countdown--;
            const el = byId('rebootCountdown');
            if (el) el.textContent = `Reconnecting in ${countdown}s...`;
            if (countdown <= 0) {
                clearInterval(timer);
                location.reload();
            }
        }, 1000);
    } else { toast(res?.msg || 'Failed', 'error'); btn.disabled = false; btn.innerHTML = '<i class="bi bi-power"></i> Restart Server'; }
}

async function loadServiceStatus() {
    const res = await api('/api/server/services');
    if (!res?.success) return;
    const container = byId('serviceStatus');
    if (!container) return;
    const svcNames = {'ceylonproxy-panel': 'VPN Panel', 'xray': 'Xray Core', 'wg-quick@wg0': 'WireGuard'};
    container.innerHTML = Object.entries(res.services).map(([svc, status]) => `
        <div style="display:flex;align-items:center;gap:8px;font-size:0.85rem">
            <span class="status-dot ${status === 'active' ? 'active' : 'inactive'}"></span>
            <span style="font-weight:600">${svcNames[svc] || svc}</span>
            <span style="color:${status === 'active' ? 'var(--green)' : 'var(--red)'};margin-left:auto;font-size:0.78rem">${status.toUpperCase()}</span>
        </div>
    `).join('');
}

async function loadSystemInfo() {
    const res = await api('/api/system/info');
    if (!res?.success) return;
    const i = res.info;
    byId('sysInfoGrid').innerHTML = `
        <div class="sys-info-row"><span class="sys-info-label">OS</span><span class="sys-info-value">${escHtml(i.os || '—')}</span></div>
        <div class="sys-info-row"><span class="sys-info-label">Kernel</span><span class="sys-info-value">${escHtml(i.kernel || '—')}</span></div>
        <div class="sys-info-row"><span class="sys-info-label">Hostname</span><span class="sys-info-value">${escHtml(i.hostname || '—')}</span></div>
        <div class="sys-info-row"><span class="sys-info-label">Disk</span><span class="sys-info-value">${escHtml(i.disk_used || '—')} / ${escHtml(i.disk_total || '—')} (${escHtml(i.disk_pct || '—')})</span></div>
        <div class="sys-info-row"><span class="sys-info-label">Xray</span><span class="sys-info-value">${escHtml(i.xray_version || '—')}</span></div>
    `;
}
// ─── iSponsorBlockTV ─────────────────────────────────────────────────────
const ISBTV_CATS = [
    { id: 'sponsor',          label: 'Sponsor',       color: '#10b981' },
    { id: 'selfpromo',        label: 'Self Promo',    color: '#f59e0b' },
    { id: 'interaction',      label: 'Interaction',   color: '#3b82f6' },
    { id: 'intro',            label: 'Intro',         color: '#8b5cf6' },
    { id: 'outro',            label: 'Outro',         color: '#ec4899' },
    { id: 'preview',          label: 'Preview',       color: '#06b6d4' },
    { id: 'filler',           label: 'Filler',        color: '#6b7280' },
    { id: 'music_offtopic',   label: 'Music OffTopic',color: '#ef4444' },
    { id: 'exclusive_access', label: 'Excl. Access',  color: '#f97316' },
    { id: 'hook',             label: 'Hook',          color: '#a855f7' },
];

let isbtvConfig = {};
let isbtvLogsPaused = false;
let isbtvRawLogs = [];

function loadISBTV() {
    if (currentTab !== 'isbtv') return;
    byId('isbtvSaveBtn').disabled = true;
    api('/api/isbtv/status')
        .then(data => {
            if (!data?.success) {
                byId('isbtvServiceBadge').textContent = 'Unavailable';
                byId('isbtvDevicesLabel').textContent = 'Refresh to try again.';
                return;
            }

            // Service badge
            const badge = byId('isbtvServiceBadge');
            const icon  = byId('isbtvStatusIcon');
            const notInstalled = byId('isbtvNotInstalled');
            const statsWrap = byId('isbtvStatsWrap');

            if (data.service === 'unknown') {
                badge.textContent = 'Not Installed';
                badge.className = 'badge';
                badge.style.background = '#6b7280';
                icon.style.color = '#6b7280';
                notInstalled.style.display = 'block';
                statsWrap.style.display = 'none';
                byId('isbtvStartBtn').disabled = true;
                byId('isbtvRestartBtn').disabled = true;
                byId('isbtvStopBtn').disabled = true;
            } else {
                notInstalled.style.display = 'none';
                statsWrap.style.display = 'block';
                byId('isbtvStartBtn').disabled = false;
                byId('isbtvRestartBtn').disabled = false;
                byId('isbtvStopBtn').disabled = false;

                if (data.running) {
                    badge.textContent = '● Running';
                    badge.className = 'badge badge-green';
                    icon.style.color = '#10b981';
                } else {
                    badge.textContent = '○ Stopped';
                    badge.className = 'badge';
                    badge.style.background = '#ef4444';
                    icon.style.color = '#ef4444';
                }
            }

            // Devices
            const devs = data.devices || [];
            const devLabel = byId('isbtvDevicesLabel');
            devLabel.textContent = devs.length
                ? `${devs.length} device${devs.length > 1 ? 's' : ''} connected: ${devs.map(d => d.name || 'YouTube on TV').join(', ')}`
                : 'No devices configured — click Add / Pair TV below';
            renderISBTVDevices(devs);

            // Skip stats
            const stats = data.stats || {};
            byId('isbtvTotalSkipped').textContent = stats.total_skipped ?? 0;
            const byTypeEl = byId('isbtvByType');
            const byType = stats.by_type || {};
            const catKeys = Object.keys(byType);
            if (catKeys.length) {
                byTypeEl.innerHTML = catKeys.map(k => {
                    const cat = ISBTV_CATS.find(c => c.id === k);
                    const color = cat ? cat.color : '#6b7280';
                    return `<span class="badge" style="background:${color}22;color:${color};border:1px solid ${color}44">${cat ? cat.label : k}: ${byType[k]}</span>`;
                }).join('');
            } else {
                byTypeEl.innerHTML = '<span style="color:var(--muted);font-size:0.8rem">No skips recorded yet</span>';
            }

            // Config
            isbtvConfig = data.config || {};
            renderISBTVCategories(data.skip_categories || []);
            byId('isbtvMuteAds').checked = !!data.mute_ads;
            byId('isbtvSkipAds').checked  = !!data.skip_ads;
            byId('isbtvSaveBtn').disabled = false;
        })
        .catch(() => toast('TV status unavailable', 'error'));
}

function renderISBTVDevices(devices) {
    const list = byId('isbtvDevicesList');
    if (!list) return;
    if (!devices || devices.length === 0) {
        list.innerHTML = `
            <div style="text-align:center;padding:24px 16px;background:var(--bg-card);border:1px dashed var(--border);border-radius:10px">
                <i class="bi bi-tv" style="font-size:2rem;color:var(--muted);margin-bottom:8px;display:inline-block"></i>
                <div style="font-size:0.9rem;font-weight:600;color:var(--text);margin-bottom:4px">No TV Devices Paired</div>
                <div style="font-size:0.8rem;color:var(--muted);margin-bottom:14px">Link your TV using a 12-digit code from the YouTube app on your TV</div>
                <button class="btn btn-accent btn-sm" onclick="showAddDeviceModal()">
                    <i class="bi bi-plus-lg"></i> Pair Your First TV
                </button>
            </div>`;
        return;
    }

    list.innerHTML = devices.map(dev => {
        const sid = dev.screen_id || '';
        const shortSid = sid.length > 24 ? sid.substring(0, 12) + '...' + sid.substring(sid.length - 8) : sid;
        const name = dev.name || 'YouTube on TV';
        return `
            <div class="device-card-modern">
                <div style="display:flex;align-items:center;gap:12px;min-width:200px">
                    <div style="width:40px;height:40px;border-radius:8px;background:rgba(124,58,237,0.15);color:var(--accent);display:flex;align-items:center;justify-content:center;font-size:1.25rem">
                        <i class="bi bi-tv-fill"></i>
                    </div>
                    <div>
                        <div style="font-size:0.95rem;font-weight:600;color:var(--text)">${escHtml(name)}</div>
                        <div style="font-size:0.75rem;color:var(--muted);font-family:monospace" title="${escHtml(sid)}">ID: ${escHtml(shortSid)}</div>
                    </div>
                </div>
                <div style="display:flex;gap:6px">
                    <button class="btn btn-xs btn-secondary" data-sid="${escHtml(encodeURIComponent(sid))}" data-name="${escHtml(name)}" onclick="renameISBTVDevice(this.dataset.sid, this.dataset.name)" title="Rename Device">
                        <i class="bi bi-pencil-fill"></i> Rename
                    </button>
                    <button class="btn btn-xs btn-danger" data-sid="${escHtml(encodeURIComponent(sid))}" data-name="${escHtml(name)}" onclick="deleteISBTVDevice(this.dataset.sid, this.dataset.name)" title="Remove Device">
                        <i class="bi bi-trash3-fill"></i> Remove
                    </button>
                </div>
            </div>`;
    }).join('');
}

let currentPairMethod = 'code';

function showAddDeviceModal() {
    byId('pairTvCode').value = '';
    byId('pairTvName').value = '';
    byId('manualDeviceName').value = '';
    byId('manualScreenId').value = '';
    switchPairMethod('code');
    openModal('deviceModal');
}

function switchPairMethod(method) {
    currentPairMethod = method;
    const codeTab = byId('pairTabCodeBtn');
    const manualTab = byId('pairTabManualBtn');
    const codeSection = byId('pairMethodCode');
    const manualSection = byId('pairMethodManual');
    const submitBtn = byId('submitDeviceBtn');

    if (method === 'code') {
        codeTab.classList.add('active');
        manualTab.classList.remove('active');
        codeSection.style.display = 'block';
        manualSection.style.display = 'none';
        submitBtn.innerHTML = '<i class="bi bi-link-45deg"></i> Pair TV';
    } else {
        manualTab.classList.add('active');
        codeTab.classList.remove('active');
        manualSection.style.display = 'block';
        codeSection.style.display = 'none';
        submitBtn.innerHTML = '<i class="bi bi-plus-lg"></i> Add Device';
    }
}

function submitDeviceAction() {
    if (currentPairMethod === 'code') {
        submitPairCode();
    } else {
        submitManualDevice();
    }
}

function submitPairCode() {
    const codeInput = byId('pairTvCode');
    const nameInput = byId('pairTvName');
    const pairing_code = codeInput.value.trim().replace(/[\s\-]/g, '');
    const name = nameInput.value.trim();

    if (!pairing_code || pairing_code.length < 9) {
        toast('Please enter the 12-digit TV pairing code', 'error');
        codeInput.focus();
        return;
    }

    const btn = byId('submitDeviceBtn');
    const errEl = byId('pairCodeError');
    btn.disabled = true;
    btn.innerHTML = '<i class="bi bi-hourglass-split"></i> Pairing with YouTube...';
    errEl.style.display = 'none';

    fetch('/api/isbtv/devices/pair-code', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({pairing_code, name})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            toast('✅ ' + (data.msg || 'Device paired successfully!'));
            closeAllModals();
            setTimeout(loadISBTV, 800);
        } else {
            errEl.textContent = '⚠️ ' + (data.msg || 'Pairing failed.');
            errEl.style.display = 'block';
            toast('Pairing failed: ' + data.msg, 'error');
        }
    })
    .catch(err => {
        errEl.textContent = '⚠️ Network error — is the panel reachable?';
        errEl.style.display = 'block';
        toast('Request failed: ' + err.message, 'error');
    })
    .finally(() => {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-link-45deg"></i> Pair TV';
    });
}

function submitManualDevice() {
    const nameInput = byId('manualDeviceName');
    const sidInput = byId('manualScreenId');
    const name = nameInput.value.trim() || 'YouTube on TV';
    const screen_id = sidInput.value.trim();

    if (!screen_id) {
        toast('Please enter the Screen ID');
        sidInput.focus();
        return;
    }

    const btn = byId('submitDeviceBtn');
    btn.disabled = true;
    btn.innerHTML = '<i class="bi bi-hourglass-split"></i> Saving...';

    fetch('/api/isbtv/devices', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name, screen_id})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            toast(data.msg);
            closeAllModals();
            loadISBTV();
        } else {
            toast('Failed: ' + data.msg, 'error');
        }
    })
    .catch(() => toast('Request failed', 'error'))
    .finally(() => {
        btn.disabled = false;
        btn.innerHTML = '<i class="bi bi-plus-lg"></i> Add Device';
    });
}

function deleteISBTVDevice(encodedSid, name) {
    if (!confirm(`Are you sure you want to remove "${name}" from iSponsorBlockTV?\n\nSponsor-skipping will stop for this TV.`)) {
        return;
    }
    fetch(`/api/isbtv/devices/${encodedSid}`, { method: 'DELETE' })
        .then(r => r.json())
        .then(data => {
            if (data.success) {
                toast('Device removed');
                loadISBTV();
            } else {
                toast('Failed: ' + data.msg, 'error');
            }
        })
        .catch(() => toast('Request failed', 'error'));
}

function renameISBTVDevice(encodedSid, currentName) {
    const newName = prompt(`Enter new name for device:`, currentName);
    if (!newName || newName.trim() === currentName) return;

    fetch(`/api/isbtv/devices/${encodedSid}`, {
        method: 'PUT',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({name: newName.trim()})
    })
    .then(r => r.json())
    .then(data => {
        if (data.success) {
            toast('Device renamed');
            loadISBTV();
        } else {
            toast('Failed: ' + data.msg, 'error');
        }
    })
    .catch(() => toast('Request failed', 'error'));
}

function renderISBTVCategories(active) {
    const el = byId('isbtvCategories');
    el.innerHTML = ISBTV_CATS.map(cat => {
        const checked = active.includes(cat.id) ? 'checked' : '';
        return `<label style="display:flex;align-items:center;gap:6px;cursor:pointer;
                    background:${checked ? cat.color + '22' : 'var(--bg-card)'};
                    border:1px solid ${checked ? cat.color + '66' : 'var(--border)'};
                    border-radius:6px;padding:5px 10px;font-size:0.8rem;transition:all .2s">
                    <input type="checkbox" class="isbtv-cat-cb" value="${cat.id}" ${checked}
                        style="accent-color:${cat.color}" onchange="onISBTVCatChange(this,'${cat.color}')">
                    <span style="color:${checked ? cat.color : 'var(--text)'}">${cat.label}</span>
                </label>`;
    }).join('');
}

function onISBTVCatChange(cb, color) {
    const label = cb.closest('label');
    if (cb.checked) {
        label.style.background = color + '22';
        label.style.border = `1px solid ${color}66`;
        label.querySelector('span').style.color = color;
    } else {
        label.style.background = 'var(--bg-card)';
        label.style.border = '1px solid var(--border)';
        label.querySelector('span').style.color = 'var(--text)';
    }
}

function isbtvControl(action) {
    const btn = byId(`isbtv${action.charAt(0).toUpperCase()+action.slice(1)}Btn`);
    if (btn) { btn.disabled = true; btn.innerHTML = `<i class="bi bi-hourglass-split"></i>`; }
    fetch('/api/isbtv/control', {
        method: 'POST',
        headers: {'Content-Type': 'application/json'},
        body: JSON.stringify({action})
    })
    .then(r => r.json())
    .then(data => {
        toast(data.msg || (data.success ? 'Done' : 'Failed'), data.success ? 'success' : 'error');
        setTimeout(loadISBTV, 800);
    })
    .catch(() => toast('Request failed', 'error'))
    .finally(() => {
        btn.disabled = false;
        if (action === 'start') { btn.innerHTML = '<i class="bi bi-play-fill"></i> Start'; }
        else if (action === 'stop') { btn.innerHTML = '<i class="bi bi-stop-fill"></i> Stop'; }
        else { btn.innerHTML = '<i class="bi bi-arrow-clockwise"></i> Restart'; }
    });
}

async function saveISBTVConfig() {
    const saveBtn = byId('isbtvSaveBtn');
    saveBtn.disabled = true;
    saveBtn.innerHTML = '<i class="bi bi-hourglass-split"></i> Saving...';

    const checked = [...document.querySelectorAll('.isbtv-cat-cb:checked')].map(cb => cb.value);
    const newCfg = Object.assign({}, isbtvConfig, {
        skip_categories: checked,
        mute_ads:  byId('isbtvMuteAds').checked,
        skip_ads:  byId('isbtvSkipAds').checked,
    });

    try {
        const saved = await api('/api/isbtv/config', {method: 'POST', body: JSON.stringify({config: newCfg})});
        if (!saved?.success) {
            toast(saved?.msg || 'Could not save TV settings', 'error');
            return;
        }
        isbtvConfig = newCfg;
        saveBtn.textContent = 'Restarting…';
        const result = await api('/api/isbtv/control', {method: 'POST', body: JSON.stringify({action: 'restart'})});
        if (result?.success) toast('TV settings saved and service restarted');
        else toast('Settings saved. Could not restart the TV service.', 'error');
        loadISBTV();
    } finally {
        saveBtn.disabled = false;
        saveBtn.innerHTML = '<i class="bi bi-check-lg"></i> Save Config & Restart';
    }
}

function filterISBTVLogs() {
    const filter = (byId('isbtvLogFilter')?.value || '').toLowerCase();
    const el = byId('isbtvLogContent');
    if (!el) return;
    const lines = filter
        ? isbtvRawLogs.filter(l => l.toLowerCase().includes(filter))
        : isbtvRawLogs;
    // Color-code: green for skip, yellow for warning, red for error
    el.innerHTML = lines.map(l => {
        const ll = l.toLowerCase();
        let color = '';
        if (ll.includes('skipping') || ll.includes('skipped')) color = '#10b981';
        else if (ll.includes('error') || ll.includes('fail')) color = '#ef4444';
        else if (ll.includes('warn')) color = '#f59e0b';
        return color ? `<span style="color:${color}">${escHtml(l)}</span>` : escHtml(l);
    }).join('\n') || '<span style="color:var(--muted)">No logs found</span>';
    if (!isbtvLogsPaused) el.parentElement.scrollTop = el.parentElement.scrollHeight;
}

function escHtml(s) {
    return String(s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;')
        .replace(/"/g,'&quot;').replace(/'/g,'&#39;');
}

function toggleISBTVLogPause() {
    isbtvLogsPaused = !isbtvLogsPaused;
    const icon = byId('isbtvLogPauseIcon');
    const indicator = byId('isbtvLiveIndicator');
    byId('isbtvLogPauseBtn').setAttribute('aria-label', isbtvLogsPaused ? 'Resume TV log updates' : 'Pause TV log updates');
    byId('tvLiveText').textContent = isbtvLogsPaused ? 'Paused' : 'Live';
    refreshTab();
    if (isbtvLogsPaused) {
        icon.className = 'bi bi-play-fill';
        indicator.classList.remove('active');
    } else {
        icon.className = 'bi bi-pause-fill';
        indicator.classList.add('active');

    }
}

new ResizeObserver(drawTraffic).observe(byId('plot'));
switchTab();
