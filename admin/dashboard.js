const byId = (id) => document.getElementById(id);
const numbers = new Intl.NumberFormat();
const percent = new Intl.NumberFormat(undefined, { style: 'percent', maximumFractionDigits: 1 });
const dayFormat = new Intl.DateTimeFormat(undefined, { month: 'short', day: 'numeric', timeZone: 'UTC' });
const sessionFormat = new Intl.DateTimeFormat(undefined, {
  month: 'short', day: 'numeric', hour: 'numeric', minute: '2-digit', timeZone: 'UTC',
});
const timeFormat = new Intl.DateTimeFormat(undefined, { hour: 'numeric', minute: '2-digit', second: '2-digit' });
const DAY_MS = 86_400_000;

let snapshot;
let metric = 'signups';
let selectedDay;
let requestInFlight = false;
let sessionVersion = 0;

function showMessage(id, message = '') {
  const element = byId(id);
  element.textContent = message;
  element.hidden = message === '';
}

function formatDuration(ms) {
  if (ms === null) return '—';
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

function renderChart() {
  if (!snapshot) return;
  const { trend, activitySinceDay } = snapshot;
  const rows = trend.filter((row) => metric === 'signups' || (activitySinceDay !== null && row.day >= activitySinceDay));
  const max = Math.max(1, ...rows.map((row) => row[metric]));
  const label = metric === 'signups' ? 'signups' : 'active users';
  const detail = (row) => dayFormat.format(row.day * DAY_MS) + ' · ' + numbers.format(row[metric]) + ' ' + label;
  const focusedDay = document.activeElement?.dataset.day;
  const chart = byId('chart');
  const buttons = [];

  function select(index, focus = false) {
    selectedDay = trend[index].day;
    byId('chart-detail').textContent = detail(trend[index]);
    for (const button of buttons) {
      const selected = Number(button.dataset.day) === selectedDay;
      button.setAttribute('aria-pressed', String(selected));
      button.tabIndex = selected ? 0 : -1;
      if (selected && focus) button.focus();
    }
  }

  chart.replaceChildren(...trend.map((row, index) => {
    if (metric === 'active' && !rows.includes(row)) return document.createElement('span');
    const button = document.createElement('button');
    button.type = 'button';
    button.className = 'bar';
    button.dataset.day = String(row.day);
    button.title = detail(row);
    button.setAttribute('aria-label', detail(row));
    const bar = document.createElement('span');
    bar.style.setProperty('--height', row[metric] / max * 100 + '%');
    button.append(bar);
    button.addEventListener('click', () => select(index));
    button.addEventListener('keydown', (event) => {
      const first = trend.indexOf(rows[0]);
      if (event.key === 'ArrowLeft') select(Math.max(first, index - 1), true);
      else if (event.key === 'ArrowRight') select(Math.min(trend.length - 1, index + 1), true);
      else if (event.key === 'Home') select(first, true);
      else if (event.key === 'End') select(trend.length - 1, true);
      else return;
      event.preventDefault();
    });
    buttons.push(button);
    return button;
  }));
  const last = trend[trend.length - 1];
  const chosen = rows.find((row) => row.day === selectedDay) ?? rows[rows.length - 1];
  if (chosen) select(trend.indexOf(chosen), focusedDay === String(chosen.day));
  else byId('chart-detail').textContent = 'Awaiting activity from updated app installs.';
  byId('first-date').textContent = dayFormat.format(trend[0].day * DAY_MS);
  byId('last-date').textContent = dayFormat.format(last.day * DAY_MS);
}

function renderDashboard(data) {
  snapshot = data;
  const { users, active, listening, live, recentSessions } = data;
  const activityAvailable = data.activitySinceDay !== null;
  const values = {
    total: users.total,
    'active-today': activityAvailable ? active.daily : null,
    'active-rooms': live.activeRooms,
    'new-today': users.today,
    'new-week': users.week,
    'new-month': users.month,
    'new-year': users.year,
    'engaged-today': activityAvailable ? active.daily : null,
    'engaged-week': activityAvailable ? active.weekly : null,
    'engaged-month': activityAvailable ? active.monthly : null,
    listeners: activityAvailable ? listening.listeners : null,
    sessions: activityAvailable ? listening.sessions : null,
    'delayed-sessions': activityAvailable ? listening.lateSessions : null,
    connections: live.connections,
    connected: live.connectedUsers,
    rooms: live.activeRooms,
  };
  for (const [id, value] of Object.entries(values)) {
    byId(id).textContent = value === null ? '—' : numbers.format(value);
  }

  byId('verified').textContent = numbers.format(users.verified) + ' verified' +
    (users.total ? ' · ' + percent.format(users.verified / users.total) : '');
  byId('listening-average').textContent = formatDuration(listening.averagePerListenerMs);
  byId('listening-total').textContent = formatDuration(activityAvailable ? listening.listeningMs : null);
  byId('session-average').textContent = formatDuration(listening.averageSessionMs);
  byId('uptime').textContent = formatDuration(live.uptimeSeconds * 1_000);
  byId('stickiness').textContent = active.monthly ? percent.format(active.daily / active.monthly) : '—';
  byId('updated').textContent = 'Updated ' + timeFormat.format(data.generatedAt);
  byId('activity-note').textContent = activityAvailable
    ? 'Activity recorded since ' + dayFormat.format(data.activitySinceDay * DAY_MS) + '.'
    : 'Signup history is available now. Activity starts when updated app installs report.';

  const sessionRows = recentSessions.map((session) => {
    const row = document.createElement('tr');
    row.insertCell().textContent = sessionFormat.format(session.startedAt);
    row.insertCell().textContent = sessionFormat.format(session.endedAt);
    row.insertCell().textContent = formatDuration(session.listeningMs);
    const status = row.insertCell();
    status.textContent = session.late ? 'Delayed' : 'Received';
    if (session.late) status.className = 'delayed';
    return row;
  });
  byId('recent-sessions').replaceChildren(...sessionRows);
  byId('session-table').hidden = sessionRows.length === 0;
  byId('sessions-empty').hidden = sessionRows.length > 0;
  renderChart();
  byId('access').hidden = true;
  byId('dashboard').hidden = false;
  byId('header-actions').hidden = false;
}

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
  requestInFlight = true;
  byId('refresh').disabled = true;
  try {
    const data = await request('dashboard');
    if (version !== sessionVersion) return;
    showMessage('dashboard-error');
    renderDashboard(data);
  } catch (error) {
    if (version !== sessionVersion) return;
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

for (const selectedMetric of ['signups', 'active']) {
  byId('show-' + selectedMetric).addEventListener('click', () => {
    metric = selectedMetric;
    byId('show-signups').setAttribute('aria-pressed', String(metric === 'signups'));
    byId('show-active').setAttribute('aria-pressed', String(metric === 'active'));
    renderChart();
  });
}
byId('refresh').addEventListener('click', refresh);
document.addEventListener('visibilitychange', () => {
  if (!document.hidden && snapshot) void refresh();
});
setInterval(() => {
  if (!document.hidden && snapshot) void refresh();
}, 30_000);
void refresh();
