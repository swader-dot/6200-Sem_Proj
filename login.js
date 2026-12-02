const form = document.getElementById('login-form');
const email = document.getElementById('email');
const password = document.getElementById('password');
const reveal = document.getElementById('show-password');
const message = document.getElementById('message');
const submit = form.querySelector('[type="submit"]');
const loginPanel = document.getElementById('login-panel');
const welcomePanel = document.getElementById('welcome-panel');
const welcomeHeading = document.getElementById('welcome-heading');

function showPassword(visible) {
  password.type = visible ? 'text' : 'password';
  reveal.textContent = visible ? 'Hide' : 'Show';
  reveal.setAttribute('aria-pressed', visible);
}

reveal.addEventListener('click', () => showPassword(password.type === 'password'));
form.addEventListener('input', () => { message.hidden = true; });

for (const button of document.querySelectorAll('[data-account]')) {
  button.addEventListener('click', () => {
    email.value = `${button.dataset.account}@northline.example`;
    password.value = 'demo-shared-password';
    message.hidden = true;
    showPassword(false);
    password.focus();
  });
}

form.addEventListener('submit', async (event) => {
  event.preventDefault();
  if (submit.disabled) return;
  submit.disabled = true;
  message.hidden = true;
  try {
    const response = await fetch('/api/login', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'X-Demo-Action': '1' },
      body: JSON.stringify({ email: email.value, password: password.value }),
    });
    const data = await response.json();
    if (!response.ok) {
      message.textContent = data.retryAfter ? `${data.error} (about ${data.retryAfter}s)` : data.error;
      message.hidden = false;
      return;
    }
    form.reset();
    showPassword(false);
    welcomeHeading.textContent = `Welcome, ${data.name.split(' ')[0]}.`;
    document.getElementById('welcome-email').textContent = data.email;
    loginPanel.hidden = true;
    welcomePanel.hidden = false;
    welcomeHeading.focus();
  } catch {
    message.textContent = 'The sign-in service is unavailable. Try again.';
    message.hidden = false;
  } finally {
    submit.disabled = false;
  }
});

document.getElementById('return').addEventListener('click', () => {
  welcomePanel.hidden = true;
  loginPanel.hidden = false;
  email.focus();
});
