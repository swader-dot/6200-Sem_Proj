const byId = (id) => document.getElementById(id);
const fill = (id, value) => { byId(id).textContent = value; };
const labels = { md5: 'Legacy MD5', wrapped: 'Wrapped Argon2id', argon2id: 'Direct Argon2id' };
const tabs = [...document.querySelectorAll('[role="tab"]')];
const actionButtons = [...document.querySelectorAll('[data-action]')];
const notice = byId('notice');
let busy = false;
let state;
const clock = new Intl.DateTimeFormat(undefined, { timeStyle: 'medium' });

function selectTab(index, focus = false) {
  for (const [position, tab] of tabs.entries()) {
    const selected = position === index;
    tab.setAttribute('aria-selected', selected);
    tab.tabIndex = selected ? 0 : -1;
    byId(tab.getAttribute('aria-controls')).hidden = !selected;
  }
  if (focus) tabs[index].focus();
}

for (const [index, tab] of tabs.entries()) {
  tab.addEventListener('click', () => selectTab(index));
  tab.addEventListener('keydown', (event) => {
    const positions = {
      ArrowRight: (index + 1) % tabs.length,
      ArrowLeft: (index + tabs.length - 1) % tabs.length,
      Home: 0, End: tabs.length - 1,
    };
    if (!Object.hasOwn(positions, event.key)) return;
    event.preventDefault();
    selectTab(positions[event.key], true);
  });
}

function element(tag, value, className = '') {
  const node = document.createElement(tag);
  node.textContent = value;
  node.className = className;
  return node;
}

function refreshControls() {
  for (const button of actionButtons) button.disabled = busy || !state;
  byId('reset-form').querySelector('button').disabled = busy;
}

function renderLatest(event) {
  fill('latest-title', event.title);
  fill('latest-detail', event.detail);
  const time = byId('latest-time');
  time.dateTime = event.time;
  time.textContent = clock.format(new Date(event.time));
  const stages = byId('latest-stages');
  stages.hidden = event.stages.length === 0;
  stages.replaceChildren(...event.stages.map((stage) => element('li', stage)));
}

function renderState(data) {
  if (state?.run === data.run && data.revision <= state.revision) return;
  if (state?.group !== data.group) byId('group').value = data.group;
  state = data;
  renderLatest(data.events[0]);
  for (const [name, count] of Object.entries(data.counts)) fill(`count-${name}`, count);
  const weak = data.accounts.filter((account) => account.cohort === 'Common').length;
  fill('profile', `Profile ${data.group % 4} · ${weak} common / ${data.accounts.length - weak} higher entropy`);
  byId('accounts').replaceChildren(...data.accounts.map((account) => {
    const row = document.createElement('tr');
    const identity = document.createElement('td');
    identity.append(element('b', account.name), element('small', `${account.cohort} · ${account.dormant ? 'Dormant cohort' : 'Active cohort'}`));
    row.append(identity,
      element('td', labels[account.algorithm], `algorithm ${account.algorithm}`),
      element('td', `${account.fingerprint}…`, 'mono'),
      element('td', account.salt ? `${account.salt}…` : '—', 'mono'));
    return row;
  }));
  byId('events').replaceChildren(...data.events.map((event) => {
    const row = document.createElement('li');
    const time = element('time', clock.format(new Date(event.time)));
    time.dateTime = event.time;
    row.append(time, element('strong', event.title), element('span', event.detail));
    return row;
  }));
  refreshControls();
}

function renderBenchmark(result) {
  fill('md5-time', `${(result.md5.ms * 1000).toFixed(2)} µs`);
  fill('argon-time', `${result.argon2id.ms.toFixed(1)} ms`);
  fill('cost-ratio', `${Math.round(result.argon2id.ms / result.md5.ms).toLocaleString()}×`);
  fill('md5-samples', `${result.md5.samples.toLocaleString()} verification calls`);
  fill('argon-samples', `${result.argon2id.samples} verification calls`);
  fill('salt-result', result.equalLegacy && result.differentSalts && result.differentTags
    ? 'The two unsalted MD5 records match. The two Argon2id records use different salts and produce different digests.'
    : 'The salt comparison returned an unexpected result.');
}

function renderCrack(result) {
  fill('crack-md5', `${result.md5.crackedCount} / ${result.md5.recordsAttacked}`);
  fill('crack-md5-detail', `${Math.round(result.md5.attemptsPerSecond).toLocaleString()} guesses/s · ${result.wordlistSize}-word list`);
  if (result.argon2id) {
    const a = result.argon2id;
    fill('crack-argon', a.crackedAt ? `Cracked at guess ${a.crackedAt}` : `Not cracked in ${a.elapsedMs.toFixed(0)} ms`);
    fill('crack-argon-detail', `${a.attempts} of ${a.wordlistSize} guesses · ${a.perGuessMs.toFixed(1)} ms/guess`);
  } else {
    fill('crack-argon', '—');
    fill('crack-argon-detail', 'No modern record yet — sign in or wrap first.');
  }
}

const scenarios = {
  single: ['Single source', 'A single source targeted Alex. The legitimate user tried from a separate IP.'],
  distributed: ['Distributed sources', 'Three sources targeted Alex. Account backoff applied across sources and could also delay the returning user.'],
  shared: ['Shared IP', 'One source alternated between two accounts. The valid user shared that IP and had to wait for its sliding window.'],
};

function renderSimulation(result, scenario) {
  byId('simulation').hidden = false;
  fill('scenario-label', scenarios[scenario][0]);
  fill('simulation-note', scenarios[scenario][1]);
  fill('checked', result.checked);
  fill('blocked', result.blocked);
  fill('wait', `${result.wait} s`);
  byId('attempts').replaceChildren(...result.rows.map((attempt) => {
    const row = document.createElement('tr');
    row.append(element('td', `+${attempt.time} s`, 'mono'), element('td', attempt.source),
      element('td', attempt.account),
      element('td', attempt.valid ? `Valid login · ${attempt.outcome}` : attempt.outcome,
        attempt.outcome === 'Signed in' ? 'success' : attempt.outcome === 'Verified · incorrect' ? '' : 'deferred'),
      element('td', attempt.wait ? `${attempt.wait} s` : '—', 'mono'));
    return row;
  }));
}

function showNotice(message, error = false) {
  notice.hidden = !message;
  notice.classList.toggle('error', error);
  notice.textContent = message;
}

async function request(action, readOnly = false) {
  const response = await fetch(`/api/${action}`, readOnly ? {} : {
    method: 'POST', headers: { 'X-Demo-Action': '1' },
  });
  const data = await response.json();
  if (!response.ok) throw new Error(data.error);
  return data;
}

async function run(action) {
  if (busy) return;
  busy = true;
  refreshControls();
  showNotice(action === 'benchmark' ? 'Measuring verification cost…' : 'Running demo action…');
  try {
    const result = await request(action);
    if (action === 'benchmark') {
      renderBenchmark(result);
      showNotice('Benchmark complete.');
    } else if (action === 'crack') {
      renderCrack(result);
      showNotice('Dictionary attack complete.');
    } else if (action.startsWith('simulate?')) {
      renderSimulation(result, new URLSearchParams(action.split('?')[1]).get('scenario'));
      showNotice('Replay complete.');
    } else {
      renderState(result);
      if (action.startsWith('reset?')) {
        byId('simulation').hidden = true;
        for (const id of ['md5-time', 'argon-time', 'cost-ratio']) fill(id, '—');
        for (const id of ['md5-samples', 'argon-samples']) fill(id, 'Median time per check');
        fill('salt-result', 'Run the benchmark to compare independently salted records for the same credential.');
        fill('crack-md5', '—');
        fill('crack-argon', '—');
        fill('crack-md5-detail', 'Run the attack');
        fill('crack-argon-detail', 'Run the attack');
        selectTab(0, true);
      }
      showNotice('');
    }
  } catch (error) {
    showNotice(error.message, true);
  } finally {
    busy = false;
    refreshControls();
  }
}

for (const button of actionButtons) button.addEventListener('click', () => run(button.dataset.action));
byId('reset-form').addEventListener('submit', (event) => {
  event.preventDefault();
  run(`reset?group=${encodeURIComponent(byId('group').value)}`);
});
refreshControls();

async function poll() {
  const connection = byId('connection');
  if (!busy) {
    try {
      const data = await request('state', true);
      if (!busy) renderState(data);
      connection.classList.remove('disconnected');
      connection.querySelector('b').textContent = 'Live · Local demo';
    } catch {
      connection.classList.add('disconnected');
      connection.querySelector('b').textContent = 'Reconnecting…';
    }
  }
  setTimeout(poll, 650);
}
poll();
