'use strict';

const COMMAND_FORMAT = 'secure-session-command';
const COMMAND_DOMAIN = 'secure-session-command-v1\0';
const ENDPOINT_FORMAT = 'secure-session-endpoint';
const ENDPOINT_DOMAIN = 'secure-session-endpoint-v1\0';
const POLL_MS = 2000;
const RETRY_DELAY_MS = 800;

let meta = null;
let topic = null;
let endpoint = null;
let endpointSealed = null;
let publicKey = null;
let vaultKey = null;
let attemptId = null;
let pollTimer = null;
let refreshing = false;
let unlocked = false;
let runnerSeen = false;

function status(message, kind = '') {
  const node = document.getElementById('status');
  node.textContent = message;
  node.className = `status ${kind}`.trim();
}

function payloadState(message) {
  document.getElementById('payload-state').textContent = message;
}

function setBusy(busy) {
  document.getElementById('unlock').disabled = busy;
  document.getElementById('password').disabled = busy;
}

async function fetchJson(url, options = {}) {
  const response = await fetch(url, {
    cache: 'no-store', credentials: 'omit', referrerPolicy: 'no-referrer',
    ...options,
  });
  if (!response.ok) {
    const error = new Error(`Request failed (HTTP ${response.status}).`);
    error.status = response.status;
    throw error;
  }
  return response.json();
}

async function withRetry(action) {
  let lastError = null;
  for (let attempt = 0; attempt < 3; attempt += 1) {
    try {
      return await action();
    } catch (error) {
      lastError = error;
      if (error.status && error.status < 500) throw error;
      if (attempt < 2) {
        await new Promise((resolve) => setTimeout(resolve, RETRY_DELAY_MS));
      }
    }
  }
  throw lastError || new Error('Request failed.');
}

function normalizeEndpoint(rawEndpoint) {
  let parsed;
  try {
    parsed = new URL(rawEndpoint);
  } catch {
    throw new Error('This link is missing its session endpoint. Open the link from the workflow run summary.');
  }
  if (
    parsed.protocol !== 'https:' || parsed.username || parsed.password ||
    parsed.search || parsed.hash || (parsed.pathname !== '/' && parsed.pathname !== '')
  ) {
    throw new Error('This link has an invalid session endpoint.');
  }
  return parsed.origin;
}

function decodeEndpointToken(encoded) {
  let value;
  try {
    const raw = SessionCrypto.fromBase64Url(encoded);
    value = JSON.parse(SessionCrypto.utf8Decode(raw));
  } catch {
    throw new Error('This link has an invalid session endpoint.');
  }
  if (
    !value || value.format !== ENDPOINT_FORMAT || value.version !== 1 ||
    typeof value.iv !== 'string' || typeof value.ciphertext !== 'string' ||
    typeof value.tag !== 'string'
  ) {
    throw new Error('This link has an invalid session endpoint.');
  }
  return value;
}

function parseLink() {
  const params = new URLSearchParams(location.hash.replace(/^#/, ''));
  const value = params.get('s') || '';
  if (!/^[a-z0-9_-]{8,64}$/.test(value)) {
    throw new Error('This link is incomplete. Open the link from the workflow run summary.');
  }
  const encoded = params.get('k') || '';
  if (!/^[A-Za-z0-9_-]{100,1024}$/.test(encoded)) {
    throw new Error('This link is missing its session key. Open the link from the workflow run summary.');
  }
  const spki = SessionCrypto.fromBase64Url(encoded);
  if (spki.length < 100 || spki.length > 1024) {
    throw new Error('This link has an invalid session key.');
  }
  const sealed = params.get('e') || '';
  const rawEndpoint = params.get('u') || '';
  let endpoint = null;
  let endpointSealed = null;
  if (sealed) {
    endpointSealed = decodeEndpointToken(sealed);
  } else if (rawEndpoint) {
    endpoint = normalizeEndpoint(rawEndpoint);
  } else {
    throw new Error('This link is missing its session endpoint. Open the link from the workflow run summary.');
  }
  return {
    topic: value,
    publicKey: SessionCrypto.toBase64(spki),
    endpoint,
    endpointSealed,
  };
}

function validateMeta(value) {
  const expected = {
    format: 'secure-session', version: 1, kdf: 'PBKDF2-HMAC-SHA256',
  };
  for (const [key, wanted] of Object.entries(expected)) {
    if (!value || value[key] !== wanted) throw new Error('This page is not configured for this session.');
  }
  if (!Number.isInteger(value.iterations) || value.iterations < 100000 || value.iterations > 10000000) {
    throw new Error('This page has invalid KDF settings.');
  }
  const salt = SessionCrypto.fromBase64(value.salt || '');
  if (salt.length !== 16) throw new Error('This page has invalid session metadata.');
  return value;
}

function handshakeUrl(path, extra = {}) {
  const params = new URLSearchParams({ s: topic, ...extra });
  return `${endpoint}${path}?${params.toString()}`;
}

async function handshakeGet(path, extra = {}) {
  return fetchJson(handshakeUrl(path, extra));
}

async function handshakePost(path, payload) {
  return fetchJson(handshakeUrl(path), {
    method: 'POST',
    body: JSON.stringify(payload),
    headers: { 'Content-Type': 'application/json' },
  });
}

async function showCommand(clear) {
  const text = SessionCrypto.utf8Decode(clear).trim();
  let command = text;
  // Automatic-session runs seal a JSON document so the local watcher can read
  // the session endpoint and token without parsing the shell command.
  try {
    const document = JSON.parse(text);
    if (document && typeof document.command === 'string') {
      command = document.command.trim();
    }
  } catch {
    // Older sessions sealed the shell command directly.
  }
  if (!command) throw new Error('The session command is empty.');
  document.getElementById('command').value = command;
  document.getElementById('command-panel').classList.remove('hidden');
  unlocked = true;
  setBusy(false);
  stopPolling();
  status('Unlocked. Copy the command and run it on the remote machine.', 'success');
  payloadState('Session ready.');
}

async function tryCommand(key, sealed) {
  const clear = await SessionCrypto.openSealed(
    key, sealed, COMMAND_DOMAIN, COMMAND_FORMAT,
  );
  vaultKey = key;
  await showCommand(clear);
  return true;
}

function handleState(message) {
  if (!message || message.t !== 'status') return;
  const state = message.state;
  if (state === 'waiting') {
    runnerSeen = true;
    if (!unlocked) {
      status('');
      payloadState('Session ready. Enter the passphrase once.');
    }
  } else if (state === 'accepted') {
    runnerSeen = true;
    if (!unlocked) {
      if (attemptId && message.id === attemptId) {
        status('Passphrase accepted. Starting the session…', 'success');
        payloadState('The runner is starting the session…');
      } else {
        payloadState('The runner is starting the session…');
      }
    }
  } else if (state === 'rejected') {
    if (attemptId && message.id === attemptId) {
      vaultKey = null;
      setBusy(false);
      status('Incorrect passphrase. Try again.', 'error');
      payloadState('The runner rejected the passphrase.');
    } else if (!unlocked) {
      status('');
      payloadState('Session ready. Enter the passphrase once.');
    }
  } else if (state === 'ready') {
    runnerSeen = true;
    if (!unlocked) payloadState('Session ready. Waiting for the encrypted command…');
  } else if (state === 'timeout') {
    stopPolling();
    setBusy(false);
    status('The session timed out. Start the workflow again.', 'error');
    payloadState('The runner stopped waiting for the passphrase.');
  } else if (state === 'locked') {
    stopPolling();
    setBusy(false);
    status('Too many attempts. Start the workflow again.', 'error');
    payloadState('The runner locked this session.');
  }
}

async function refresh() {
  if (refreshing || !endpoint || !topic) return;
  refreshing = true;
  try {
    const message = await handshakeGet('/handshake/command');
    runnerSeen = true;
    if (message && message.t === 'cmd' && message.cmd) {
      if (vaultKey && !unlocked) {
        try {
          await tryCommand(vaultKey, message.cmd);
        } catch {
          vaultKey = null;
          attemptId = null;
          stopPolling();
          setBusy(false);
          status('Incorrect passphrase for this session.', 'error');
          payloadState('The command could not be decrypted with this passphrase.');
        }
      } else if (!unlocked) {
        payloadState('Session ready. Enter the passphrase once.');
      }
      return;
    }
    if (message && message.t === 'status') {
      handleState(message);
    }
  } catch {
    // Keep the last visible state; the next poll retries.
  } finally {
    refreshing = false;
  }
}

function startPolling(interval = POLL_MS) {
  stopPolling();
  pollTimer = setInterval(() => {
    refresh().catch(() => {
      // Keep the last visible state; the next poll retries.
    });
  }, interval);
  refresh().catch(() => {});
}

function stopPolling() {
  if (pollTimer !== null) {
    clearInterval(pollTimer);
    pollTimer = null;
  }
}

async function decryptEndpoint(key) {
  try {
    const clear = await SessionCrypto.openSealed(
      key, endpointSealed, ENDPOINT_DOMAIN, ENDPOINT_FORMAT,
    );
    return normalizeEndpoint(SessionCrypto.utf8Decode(clear).trim());
  } catch {
    throw new Error('Incorrect passphrase for this session.');
  }
}

async function unlock(password) {
  if (!publicKey) throw new Error('This link is missing its session key.');
  if (password.length < 16) throw new Error('The passphrase must be at least 16 characters.');
  const key = await SessionCrypto.deriveKey(password, meta.salt, meta.iterations);
  attemptId = null;
  if (!endpoint) {
    try {
      endpoint = await decryptEndpoint(key);
    } catch (error) {
      vaultKey = null;
      throw error;
    }
    status('Connecting to the session…');
  }

  let message;
  try {
    message = await withRetry(() => handshakeGet('/handshake/command'));
  } catch {
    throw new Error('Could not reach the session runner. Try again.');
  }
  if (message && message.t === 'cmd' && message.cmd) {
    try {
      await tryCommand(key, message.cmd);
      return;
    } catch {
      throw new Error('Incorrect passphrase for this session.');
    }
  }
  if (message && message.t === 'status') {
    handleState(message);
    if (message.state === 'timeout') {
      throw new Error('The session timed out. Start the workflow again.');
    }
    if (message.state === 'locked') {
      throw new Error('Too many attempts. Start the workflow again.');
    }
    if (message.state === 'accepted' || message.state === 'ready') {
      vaultKey = key;
      attemptId = null;
      status('Passphrase accepted. Starting the session…', 'success');
      payloadState('The runner is starting the session…');
      startPolling();
      return;
    }
  }

  vaultKey = key;
  attemptId = SessionCrypto.randomHex(12);
  const wrapped = await SessionCrypto.rsaEncrypt(publicKey, key);
  let result;
  try {
    result = await withRetry(() => handshakePost('/handshake/key', {
      t: 'key', v: 1, id: attemptId, key: SessionCrypto.toBase64(wrapped),
    }));
  } catch {
    vaultKey = null;
    attemptId = null;
    throw new Error('Could not send the passphrase to the runner. Try again.');
  }
  if (result && result.accepted === true) {
    status('Passphrase accepted. Starting the session…', 'success');
    payloadState('The runner is starting the session…');
    startPolling();
    return;
  }
  if (result && result.state === 'rejected') {
    vaultKey = null;
    throw new Error('Incorrect passphrase. Try again.');
  }
  if (result && result.state === 'locked') {
    vaultKey = null;
    attemptId = null;
    stopPolling();
    throw new Error('Too many attempts. Start the workflow again.');
  }
  if (result && result.state === 'timeout') {
    vaultKey = null;
    attemptId = null;
    stopPolling();
    throw new Error('The session timed out. Start the workflow again.');
  }
  if (result && result.state === 'accepted') {
    attemptId = null;
    status('Passphrase accepted. Starting the session…', 'success');
    payloadState('The runner is starting the session…');
    startPolling();
    return;
  }
  vaultKey = null;
  attemptId = null;
  throw new Error('The runner rejected the passphrase.');
}

async function load() {
  setBusy(true);
  try {
    const link = parseLink();
    topic = link.topic;
    publicKey = link.publicKey;
    endpoint = link.endpoint;
    endpointSealed = link.endpointSealed;
    meta = validateMeta(await fetchJson('vault.json'));
    await SessionCrypto.validatePublicKey(publicKey);
    status('');
    if (endpoint) {
      payloadState('Connecting to the session…');
      await refresh();
      if (!runnerSeen) payloadState('Waiting for the session to start…');
      startPolling();
    } else {
      payloadState('Enter the passphrase to connect to the waiting runner.');
    }
    setBusy(false);
  } catch (error) {
    const message = error.message || 'Could not load this session.';
    setBusy(false);
    status(message, 'error');
    payloadState('This page could not start the session.');
  }
}

document.getElementById('unlock-form').addEventListener('submit', async (event) => {
  event.preventDefault();
  const input = document.getElementById('password');
  const password = input.value;
  if (!password) return;
  setBusy(true);
  status('Deriving the session key locally…');
  try {
    await unlock(password);
    input.value = '';
  } catch (error) {
    setBusy(false);
    status(error.message || 'Could not unlock this session.', 'error');
  }
});

document.getElementById('copy').addEventListener('click', async () => {
  const field = document.getElementById('command');
  try {
    await navigator.clipboard.writeText(field.value);
    status('Command copied. Paste it into the remote shell.', 'success');
  } catch {
    field.focus();
    field.select();
    status('Clipboard blocked. The command is selected; copy it manually.');
  }
});

document.getElementById('clear').addEventListener('click', () => {
  document.getElementById('command').value = '';
  document.getElementById('command-panel').classList.add('hidden');
  vaultKey = null;
  attemptId = null;
  unlocked = false;
  stopPolling();
  setBusy(false);
  status('Command cleared from this page.');
  payloadState('Enter the passphrase again to unlock the session.');
});

load();
