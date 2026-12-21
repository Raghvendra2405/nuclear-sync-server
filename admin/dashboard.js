const byId = (id) => document.getElementById(id);
const numbers = new Intl.NumberFormat();
const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });
const dayFormat = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
const sessionFormat = new Intl.DateTimeFormat(undefined, {
  year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZone: 'UTC',
});
const timeFormat = new Intl.DateTimeFormat(undefined, { year: 'numeric', month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', second: '2-digit', timeZone: 'UTC' });
const DAY_MS = 86_400_000;

let snapshot;
let metric = 'signups';
let selectedDay;
let appliedRange;
let appliedDays = 30;
const isoDay = (day) => new Date(day * DAY_MS).toISOString().slice(0, 10);
const today = () => Math.floor(Date.now() / DAY_MS);
const hours = new Intl.NumberFormat(undefined, { minimumFractionDigits: 2, maximumFractionDigits: 2 });
const absent = '\u2014';
const fmt = (value) => value === null || value === undefined ? absent : numbers.format(value);
const fmtHours = (ms) => ms === null || ms === undefined ? absent : hours.format(ms / 3_600_000);
function presetDates() {
  const days = Number(byId('preset').value);
  byId('to').max = isoDay(today());
  byId('from').max = isoDay(today());
  if (days) {
    byId('from').value = isoDay(today() - days + 1);
    byId('to').value = isoDay(today());
  }
}
function currentRange() {
  return appliedDays ? { from: isoDay(today() - appliedDays + 1), to: isoDay(today()) } : appliedRange;
}
function rangeQuery(range = currentRange()) {
  return range ? '?' + new URLSearchParams(range) : '';
}
presetDates();

let requestInFlight = false;
let sessionVersion = 0;

function showMessage(id, message = '') {
  const element = byId(id);
  element.textContent = message;
  element.hidden = message === '';
}

function formatDuration(ms) {
  if (ms === null || ms === undefined) return '—';
  const seconds = Math.round(ms / 1_000);
  const days = Math.floor(seconds / 86_400);
  const hours = Math.floor(seconds / 3_600) % 24;
  const minutes = Math.floor(seconds / 60) % 60;
  if (days) return days + 'd ' + hours + 'h';
  if (hours) return hours + 'h ' + minutes + 'm';
  if (minutes) return minutes + 'm ' + seconds % 60 + 's';
  return seconds + 's';
}

async function requestFrom(base, path, body) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 12_000);
  try {
    const response = await fetch(base + path, {
      method: body === undefined ? 'GET' : 'POST',
      headers: body === undefined ? undefined : { 'Content-Type': 'application/json' },
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      cache: 'no-store',
      signal: controller.signal,
    });
    if (!response.ok) {
      const data = await response.json().catch(() => ({}));
      const error = new Error(data.error ?? 'The server returned HTTP ' + response.status + '.');
      error.status = response.status;
      throw error;
    }
    return response.status === 204 ? undefined : await response.json();
  } catch (error) {
    if (error.name === 'AbortError' || error instanceof TypeError) {
      throw new Error('The server could not be reached. Try again.');
    }
    throw error;
  } finally {
    clearTimeout(timer);
  }
}

const request = (path, body) => requestFrom('/analytics/', path, body);
// Password reset lives on the regular account-auth routes (same table, same
// password as /analytics/login checks) rather than under /analytics — the
// admin dashboard has no separate credential store of its own.
const authRequest = (path, body) => requestFrom('/auth/', path, body);

const chartLabels = {
  signups: 'new accounts', active: 'active accounts', listeners: 'listeners', listeningMs: 'listening hours',
  downloadedMs: 'downloaded-file hours', streamedMs: 'streaming hours', sessionDays: 'session-days',
};

function renderChart() {
  if (!snapshot) return;
  const { trend } = snapshot;
  const rows = trend.filter(row => row[metric] !== null);
  const isTime = metric.endsWith('Ms');
  const value = row => row[metric] / (isTime ? 3_600_000 : 1);
  const axisMax = Math.max(4, Math.ceil(Math.max(0, ...rows.map(value)) / 4) * 4);
  const detail = row => row.date + (row.partial ? ' (partial)' : '') + ' - ' +
    (isTime ? hours.format(value(row)) : numbers.format(value(row))) + ' ' + chartLabels[metric];
  const chart = byId('chart');
  chart.style.gridTemplateColumns = 'repeat(' + trend.length + ', minmax(0, 1fr))';
  chart.style.gap = trend.length > 90 ? '0px' : trend.length > 45 ? '1px' : '2px';
  byId('chart-axis').replaceChildren(...[4, 3, 2, 1, 0].map(step => {
    const label = document.createElement('span');
    label.textContent = numbers.format(axisMax * step / 4);
    return label;
  }));
  const focusedDay = document.activeElement?.dataset.day;
  const buttons = [];
  function select(row, focus = false) {
    selectedDay = row.day;
    byId('chart-detail').textContent = detail(row);
    for (const button of buttons) {
      const selected = Number(button.dataset.day) === selectedDay;
      button.setAttribute('aria-pressed', String(selected));
      button.tabIndex = selected ? 0 : -1;
      if (selected && focus) button.focus();
    }
  }
  chart.replaceChildren(...trend.map(row => {
    if (row[metric] === null) return document.createElement('span');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'bar';
    button.dataset.day = String(row.day);
    button.dataset.partial = String(row.partial);
    button.title = detail(row);
    button.setAttribute('aria-label', detail(row));
    const bar = document.createElement('span');
    bar.style.setProperty('--height', value(row) / axisMax * 100 + '%');
    button.append(bar);
    button.addEventListener('click', () => select(row));
    button.addEventListener('keydown', event => {
      const index = rows.indexOf(row);
      if (event.key === 'ArrowLeft') select(rows[Math.max(0, index - 1)], true);
      else if (event.key === 'ArrowRight') select(rows[Math.min(rows.length - 1, index + 1)], true);
      else if (event.key === 'Home') select(rows[0], true);
      else if (event.key === 'End') select(rows[rows.length - 1], true);
      else return;
      event.preventDefault();
    });
    buttons.push(button);
    return button;
  }));
  const chosen = rows.find(row => row.day === selectedDay) ?? rows.at(-1);
  if (chosen) select(chosen, focusedDay === String(chosen.day));
  else byId('chart-detail').textContent = 'No observed activity in this period.';
  byId('first-date').textContent = trend[0].date;
  byId('last-date').textContent = trend.at(-1).date;
}

function tableRow(cells) {
  const row = document.createElement('tr');
  for (const value of cells) row.insertCell().textContent = value;
  return row;
}

function renderDashboard(data) {
  byId('from').max = isoDay(today());
  byId('to').max = isoDay(today());
  if (appliedDays && (!snapshot || (byId('from').value === snapshot.range.from && byId('to').value === snapshot.range.to))) {
    byId('from').value = data.range.from;
    byId('to').value = data.range.to;
  }
  snapshot = data;
  const { users, active, listening, live, selected, quality, range } = data;
  const available = range.activityAvailable;
  const observed = value => available ? value : null;
  const currentObserved = data.activitySinceDay !== null && data.activitySinceDay <= today();
  const receiptsObserved = quality.receiptSinceDay !== null && isoDay(quality.receiptSinceDay) <= range.to;
  const receipt = value => receiptsObserved ? value : null;
  const current = value => currentObserved ? value : null;
  const counts = {
    total: users.total, 'range-signups': selected.signups, 'range-active': observed(selected.active),
    'new-today': users.today, 'new-week': users.week, 'new-month': users.month, 'new-year': users.year,
    'engaged-today': current(active.daily), 'engaged-week': current(active.weekly), 'engaged-month': current(active.monthly),
    listeners: observed(listening.listeners), sessions: observed(listening.sessions),
    'delayed-sessions': observed(listening.lateSessions), 'user-days': observed(selected.userDays),
    connections: live.connections, connected: live.connectedUsers, rooms: live.activeRooms,
    'reporting-accounts': quality.accounts, batches: receipt(quality.batches), 'accepted-updates': receipt(quality.acceptedSegments),
    duplicates: receipt(quality.duplicateSegments), rejected: receipt(quality.rejectedRows), retries: receipt(quality.retryRows),
  };
  for (const [id, value] of Object.entries(counts)) byId(id).textContent = fmt(value);
  if (available && !listening.sessionDataComplete) {
    byId('sessions').textContent += ' (retained)';
    byId('delayed-sessions').textContent += ' (retained)';
  }
  byId('verified').textContent = fmt(users.verified) + ' verified / ' + fmt(users.total - users.verified) + ' unverified';
  byId('range-verified').textContent = fmt(selected.verifiedSignups) + ' now verified';
  byId('range-listeners').textContent = fmt(observed(selected.listeners)) + ' unique listeners';
  byId('listening-total').textContent = available ? fmtHours(listening.listeningMs) + ' h' : absent;
  byId('listening-average-note').textContent = formatDuration(listening.averagePerListenerMs) + ' mean per listener';
  byId('listening-average').textContent = formatDuration(listening.averagePerListenerMs);
  byId('session-average').textContent = formatDuration(listening.averageSessionMs);
  byId('uptime').textContent = formatDuration(live.uptimeSeconds * 1000);
  byId('stickiness').textContent = active.monthly && data.activitySinceDay <= today() - 29 ? percent.format(active.daily / active.monthly) : absent;
  byId('rolling-coverage').textContent = currentObserved && data.activitySinceDay > today() - 29
    ? 'Telemetry history covers fewer than 30 dates. The observed rolling counts have incomplete historical coverage; DAU / MAU needs 30 dates.' : '';
  byId('updated').textContent = 'Updated ' + timeFormat.format(data.generatedAt) + ' UTC';
  byId('range-summary').textContent = range.from + ' through ' + range.to + ' (UTC, ' + range.days + ' days)' +
    (range.includesToday ? ' - today is partial' : '') + ' | ' + data.trend.filter(row => row.activityAvailable).length + '/' + range.days + ' dates within observed activity history. Prior dates can change when delayed activity arrives.';
  byId('activity-note').textContent = data.activitySinceDay === null
    ? 'Activity collection is awaiting its first report.'
    : 'Earliest reported activity: ' + isoDay(data.activitySinceDay) + '. Empty dates before then have unavailable telemetry.';
  byId('first-activity').textContent = data.activitySinceDay === null ? absent : isoDay(data.activitySinceDay);
  byId('receipt-coverage').textContent = quality.receiptSinceDay === null ? 'Receipt counters are awaiting their first batch.' : 'Receipt counters available from ' + isoDay(quality.receiptSinceDay) + ' UTC.';
  byId('last-receipt').textContent = quality.lastReceivedAt === null ? absent : timeFormat.format(quality.lastReceivedAt);
  byId('coverage-note').textContent = available && !listening.sessionDataComplete
    ? 'Historical session detail is incomplete for ' + fmtHours(listening.missingSessionMs) + ' hours. Session counts and exports include retained detail only; the aggregate listening total includes the available daily history.'
    : available ? 'Retained session detail reconciles with the daily listening total for observed dates.' : 'No observed listening coverage in the selected period.';
  for (const key of ['downloaded', 'streamed', 'unknown']) {
    const ms = listening[key + 'Ms'];
    const share = listening.listeningMs ? ms / listening.listeningMs : 0;
    byId(key).textContent = available ? fmtHours(ms) + ' h' + (listening.listeningMs ? ' (' + percent.format(share) + ')' : '') : absent;
    byId(key + '-bar').style.width = share * 100 + '%';
  }
  byId('retention').replaceChildren(...data.retention.map(row => {
    const tr = tableRow(['D' + row.days, fmt(row.cohort), fmt(row.returned), row.rate === null ? absent : percent.format(row.rate)]);
    tr.title = row.from ? 'Eligible signup dates ' + row.from + ' through ' + row.to : 'No mature eligible signup dates';
    return tr;
  }));
  byId('daily-rows').replaceChildren(...[...data.trend].reverse().map(row => tableRow([
    row.date + (row.partial ? ' *' : ''), fmt(row.signups), fmt(row.verifiedSignups), fmt(row.active), fmt(row.listeners),
    fmtHours(row.listeningMs), fmtHours(row.downloadedMs), fmtHours(row.streamedMs), fmtHours(row.unknownMs),
    fmt(row.sessionDays), fmt(row.delayedSessionDays), row.activityAvailable ? row.sessionDataComplete ? 'Reconciled' : 'Partial detail' : 'Unavailable',
  ])));
  const sessionRows = data.recentSessions.map(session => tableRow([
    sessionFormat.format(session.startedAt), sessionFormat.format(session.endedAt), formatDuration(session.listeningMs),
    formatDuration(session.downloadedMs), formatDuration(session.streamedMs), session.late ? 'Delayed update' : 'Received',
  ]));
  byId('recent-sessions').replaceChildren(...sessionRows);
  byId('session-table').hidden = sessionRows.length === 0;
  byId('sessions-empty').hidden = sessionRows.length > 0;
  renderChart();
  byId('access').hidden = true;
  byId('dashboard').hidden = false;
  byId('header-actions').hidden = false;
}

function downloadFile(blob, filename) {
  const url = URL.createObjectURL(blob);
  const link = document.createElement('a');
  link.href = url;
  link.download = filename;
  link.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

byId('export-daily').addEventListener('click', () => {
  if (!snapshot) return;
  const fields = ['date', 'partial', 'activityAvailable', 'signups', 'verifiedSignups', 'active', 'listeners',
    'listeningMs', 'downloadedMs', 'streamedMs', 'unknownMs', 'sessionDays', 'delayedSessionDays', 'sessionDataComplete'];
  const header = ['date_utc', 'partial_day', 'activity_available', 'signups', 'currently_verified_signups', 'active_accounts',
    'listeners', 'listening_ms', 'downloaded_ms', 'streamed_ms', 'unknown_ms', 'session_days', 'delayed_session_days', 'session_detail_complete', 'snapshot_at_utc'];
  const csv = [header.join(','), ...snapshot.trend.map(row => fields.map(field => row[field] ?? '').concat(new Date(snapshot.generatedAt).toISOString()).join(','))].join('\r\n');
  downloadFile(new Blob([csv], { type: 'text/csv;charset=utf-8' }), 'nuclear-daily-' + snapshot.range.from + '-' + snapshot.range.to + '.csv');
});
byId('export-sessions').addEventListener('click', async () => {
  if (!snapshot) return;
  const { from, to } = snapshot.range;
  byId('export-sessions').disabled = true;
  try {
    const response = await fetch('/analytics/export' + rangeQuery({ from, to }), { credentials: 'same-origin', cache: 'no-store' });
    if (!response.ok) throw new Error((await response.json().catch(() => ({}))).error ?? 'Session export failed.');
    downloadFile(await response.blob(), 'nuclear-sessions-' + from + '-' + to + '.csv');
  } catch (error) {
    showMessage('dashboard-error', error.message);
  } finally {
    byId('export-sessions').disabled = false;
  }
});

function showLogin(message) {
  snapshot = undefined;
  byId('password').value = '';
  byId('dashboard').hidden = true;
  byId('header-actions').hidden = true;
  byId('access').hidden = false;
  showMessage('login-error', message);
}

// If a refresh is requested while another is already in flight (e.g. a
// background poll overlaps a sign-in's own post-login refresh), the second
// call used to just bail out silently and never run — leaving the UI stuck
// on whatever the first call's outcome was (the login form, if the in-flight
// call's response gets discarded by the version check below). Queuing one
// more run for right after the current one finishes guarantees a refresh
// requested during that window still actually happens.
let pendingRefresh = false;

async function refresh() {
  if (requestInFlight) { pendingRefresh = true; return; }
  const version = sessionVersion;
  const query = rangeQuery();
  requestInFlight = true;
  byId('refresh').disabled = true;
  try {
    const data = await request('dashboard' + query);
    if (version !== sessionVersion || query !== rangeQuery()) return;
    showMessage('dashboard-error');
    renderDashboard(data);
  } catch (error) {
    if (version !== sessionVersion || query !== rangeQuery()) return;
    if (error.status === 401) showLogin(snapshot ? 'Your session ended. Sign in again.' : '');
    else if (snapshot) showMessage('dashboard-error', error.message + ' Showing the last successful update.');
    else showLogin(error.message);
  } finally {
    byId('loading').hidden = true;
    byId('refresh').disabled = false;
    requestInFlight = false;
    if (pendingRefresh) {
      pendingRefresh = false;
      void refresh();
    }
  }
}

byId('login').addEventListener('submit', async (event) => {
  event.preventDefault();
  byId('sign-in').disabled = true;
  showMessage('login-error');
  try {
    await request('login', { email: byId('email').value, password: byId('password').value, code: byId('mfa-code').value.trim() });
    recoveryVersion++;
    byId('password').value = '';
    await refresh();
  } catch (error) {
    showMessage('login-error', error.message);
  } finally {
    byId('sign-in').disabled = false;
  }
});

let resetOtpToken;
// Bumped on every navigation away from the recovery flow (back-to-login,
// starting a fresh attempt, or a successful sign-in). A pending
// forgot-password/reset-password request captures the current value before
// awaiting; if it's changed by the time the response arrives, the user has
// moved on and the response must not act on the UI anymore — otherwise
// clicking "Back to sign in" while a request is in flight could get
// silently overridden when that stale response lands.
let recoveryVersion = 0;

function showAccessView(view) {
  byId('login').hidden = view !== 'login';
  byId('show-forgot').parentElement.hidden = view !== 'login';
  byId('forgot-request').hidden = view !== 'forgot-request';
  byId('forgot-reset').hidden = view !== 'forgot-reset';
  byId('back-to-login-wrap').hidden = view === 'login';
  showMessage('login-error');
  showMessage('forgot-error');
  if (view !== 'forgot-reset') showMessage('forgot-success');
}

byId('show-forgot').addEventListener('click', () => {
  recoveryVersion++;
  byId('forgot-email').value = byId('email').value;
  showAccessView('forgot-request');
});

byId('back-to-login').addEventListener('click', () => {
  recoveryVersion++;
  resetOtpToken = undefined;
  showAccessView('login');
});

byId('forgot-request').addEventListener('submit', async (event) => {
  event.preventDefault();
  const version = recoveryVersion;
  byId('send-code').disabled = true;
  showMessage('forgot-error');
  try {
    const data = await authRequest('forgot-password', { email: byId('forgot-email').value });
    if (version !== recoveryVersion) return;
    resetOtpToken = data.otpToken;
    showAccessView('forgot-reset');
  } catch (error) {
    if (version !== recoveryVersion) return;
    showMessage('forgot-error', error.message);
  } finally {
    byId('send-code').disabled = false;
  }
});

byId('forgot-reset').addEventListener('submit', async (event) => {
  event.preventDefault();
  const version = recoveryVersion;
  byId('do-reset').disabled = true;
  showMessage('forgot-error');
  try {
    await authRequest('reset-password', {
      otpToken: resetOtpToken,
      code: byId('reset-code').value,
      newPassword: byId('reset-password').value,
    });
    if (version !== recoveryVersion) return;
    resetOtpToken = undefined;
    byId('email').value = byId('forgot-email').value;
    byId('reset-code').value = '';
    byId('reset-password').value = '';
    showAccessView('login');
    showMessage('forgot-success', 'Password changed — sign in with your new password.');
    byId('password').focus();
  } catch (error) {
    if (version !== recoveryVersion) return;
    showMessage('forgot-error', error.message);
  } finally {
    byId('do-reset').disabled = false;
  }
});

byId('logout').addEventListener('click', async () => {
  byId('logout').disabled = true;
  try {
    await request('logout', {});
    sessionVersion++;
    showLogin();
    byId('email').focus();
  } catch (error) {
    showMessage('dashboard-error', error.message);
  } finally {
    byId('logout').disabled = false;
  }
});

byId('metric').addEventListener('change', () => {
  metric = byId('metric').value;
  renderChart();
});
byId('preset').addEventListener('change', presetDates);
for (const id of ['from', 'to']) {
  byId(id).addEventListener('change', () => { byId('preset').value = 'custom'; });
}
byId('range-form').addEventListener('submit', event => {
  event.preventDefault();
  const from = byId('from').value;
  const to = byId('to').value;
  if (from > to || to > isoDay(today()) || (Date.parse(to) - Date.parse(from)) / DAY_MS >= 366) {
    showMessage('dashboard-error', 'Choose up to 366 UTC dates ending today or earlier.');
    return;
  }
  appliedRange = { from, to };
  appliedDays = Number(byId('preset').value) || 0;
  selectedDay = undefined;
  void refresh();
});
byId('refresh').addEventListener('click', refresh);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && snapshot) void refresh();
});
setInterval(() => {
  if (!document.hidden && snapshot) void refresh();
}, 30_000);
void refresh();
