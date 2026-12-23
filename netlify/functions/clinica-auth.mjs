import {createCipheriv, createDecipheriv, createHash, hkdfSync, randomBytes} from 'node:crypto';

const origins = new Set([
  'https://eobichoclinica.netlify.app',
  'https://eobichodashboard.netlify.app'
]);
const dashboard = 'https://eobichodashboard.netlify.app';
const clientId = '425787063289-us90aj6lo08jm476knrbrcclsd4sbvua.apps.googleusercontent.com';
const deployment = 'AKfycbzVX4t0MrYkdOUb2u2fJk7WlFE-lpYO7h8GadjMok5HLl02q4Xagb-E0n8zrk8nbQ0';
const scopes = 'https://www.googleapis.com/auth/userinfo.email https://www.googleapis.com/auth/spreadsheets';
const path = '/.netlify/functions/clinica-auth';
const tokenEndpoint = 'https://oauth2.googleapis.com/token';
const sessionCookie = '__Host-eb-session';
const flowCookie = '__Host-eb-oauth';
const days30 = 30 * 24 * 60 * 60;

function cookie(name, value, age) {
  return name + '=' + value + '; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=' + age;
}

function cookieValue(request, name) {
  for (const item of (request.headers.get('cookie') || '').split(';')) {
    const prefix = name + '=';
    if (item.trim().startsWith(prefix)) return item.trim().slice(prefix.length);
  }
  return '';
}

function reply(status, body, options = {}) {
  const response = new Response(body === undefined ? null : JSON.stringify(body), {
    status,
    headers: {'Cache-Control': 'no-store', 'Content-Type': 'application/json; charset=utf-8',
      'Referrer-Policy': 'no-referrer', ...options.headers}
  });
  for (const item of options.cookies || []) response.headers.append('Set-Cookie', item);
  return response;
}

function redirect(location, cookies = []) {
  return reply(303, undefined, {headers: {Location: location}, cookies});
}

function key(secret, origin, name) {
  return Buffer.from(hkdfSync('sha256', secret, origin, name, 32));
}

function seal(secret, origin, name, data) {
  const iv = randomBytes(12);
  const cipher = createCipheriv('aes-256-gcm', key(secret, origin, name), iv);
  const ciphertext = Buffer.concat([cipher.update(JSON.stringify(data), 'utf8'), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), ciphertext]).toString('base64url');
}

function open(secret, origin, name, value) {
  try {
    const bytes = Buffer.from(value, 'base64url');
    const cipher = createDecipheriv('aes-256-gcm', key(secret, origin, name), bytes.subarray(0, 12));
    cipher.setAuthTag(bytes.subarray(12, 28));
    const data = JSON.parse(Buffer.concat([cipher.update(bytes.subarray(28)), cipher.final()]).toString('utf8'));
    return data.expiresAt > Date.now() ? data : null;
  } catch {
    return null;
  }
}

async function exchange(secret, parameters) {
  const response = await fetch(tokenEndpoint, {
    method: 'POST',
    body: new URLSearchParams({client_id: clientId, client_secret: secret, ...parameters}),
    signal: AbortSignal.timeout(15000)
  });
  const token = await response.json();
  return {ok: response.ok && typeof token.access_token === 'string', token};
}

async function run(token, action, payload) {
  const parameters = payload === undefined ? [action] : [action, payload];
  const response = await fetch('https://script.googleapis.com/v1/scripts/' + deployment + ':run', {
    method: 'POST',
    headers: {Authorization: 'Bearer ' + token, 'Content-Type': 'application/json'},
    body: JSON.stringify({function: 'executarClinica', parameters}),
    signal: AbortSignal.timeout(65000)
  });
  const result = await response.json();
  const error = result.error?.details?.[0]?.errorMessage || result.error?.message;
  return {status: response.status, success: response.ok && result.done && !result.error &&
    result.response && Object.hasOwn(result.response, 'result'), value: result.response?.result, error};
}

export default async function handler(request) {
  const url = new URL(request.url);
  const origin = url.origin;
  const secret = process.env.CLINICA_GOOGLE_SECRET;
  if (!origins.has(origin)) return reply(404);
  if (!secret) return reply(503, {error: 'Sessão persistente indisponível.'});
  const action = url.searchParams.get('op');
  const callback = origin + path;
  const encode = (name, data, age) => cookie(name, seal(secret, origin, name, data), age);
  const decode = name => open(secret, origin, name, cookieValue(request, name));
  const clearFlow = cookie(flowCookie, '', 0);
  const clearSession = cookie(sessionCookie, '', 0);
  try {
    if (request.method === 'GET' && action === 'login') {
      const verifier = randomBytes(32).toString('base64url');
      const state = randomBytes(32).toString('base64url');
      const authorization = new URL('https://accounts.google.com/o/oauth2/v2/auth');
      authorization.search = new URLSearchParams({
        client_id: clientId, redirect_uri: callback, response_type: 'code',
        scope: scopes, state, access_type: 'offline', prompt: 'select_account consent',
        code_challenge: createHash('sha256').update(verifier).digest('base64url'),
        code_challenge_method: 'S256'
      });
      return redirect(authorization.href, [encode(flowCookie, {verifier, state, expiresAt: Date.now() + 600000}, 600)]);
    }
    if (request.method === 'GET' && !action && (url.searchParams.has('code') || url.searchParams.has('error'))) {
      const flow = decode(flowCookie);
      const code = url.searchParams.get('code');
      if (!flow || !code || url.searchParams.get('state') !== flow.state) {
        return redirect('/?login=interrompido', [clearFlow]);
      }
      const {ok, token} = await exchange(secret, {code, code_verifier: flow.verifier,
        redirect_uri: callback, grant_type: 'authorization_code'});
      if (!ok || typeof token.refresh_token !== 'string') return redirect('/?login=interrompido', [clearFlow]);
      // O Apps Script valida o e-mail da conta antes de qualquer consulta.
      const check = await run(token.access_token, 'ler');
      if (!check.success) return redirect('/?login=sem-acesso', [clearFlow]);
      const session = {refresh: token.refresh_token, expiresAt: Date.now() + days30 * 1000};
      return redirect('/', [clearFlow, encode(sessionCookie, session, days30)]);
    }
    if (request.method !== 'POST' || request.headers.get('origin') !== origin) return reply(403);
    if (action === 'sair') return reply(204, undefined, {cookies: [clearSession]});
    if (action !== 'ler' && (action !== 'gravar' || origin === dashboard)) return reply(404);
    const session = decode(sessionCookie);
    if (!session) return reply(401, {error: 'Entre novamente com uma conta autorizada.'});
    const {ok, token} = await exchange(secret, {refresh_token: session.refresh, grant_type: 'refresh_token'});
    if (!ok) {
      if (token.error === 'invalid_grant') {
        return reply(401, {error: 'Sessão expirada.'}, {cookies: [clearSession]});
      }
      return reply(502, {error: 'O Google não conseguiu renovar a sessão.'});
    }
    const payload = action === 'gravar' ? await request.json() : undefined;
    const result = await run(token.access_token, action, payload);
    if (!result.success) {
      if (result.status === 401 || result.status === 403 || result.error?.includes('não tem acesso')) {
        return reply(401, {error: 'Esta conta não tem acesso.'}, {cookies: [clearSession]});
      }
      return reply(502, {error: 'O Apps Script não confirmou a operação.'});
    }
    const renew = session.expiresAt - Date.now() < (days30 - 86400) * 1000;
    const cookies = renew ? [encode(sessionCookie, {
      refresh: token.refresh_token || session.refresh, expiresAt: Date.now() + days30 * 1000
    }, days30)] : [];
    return reply(200, {value: result.value}, {cookies});
  } catch {
    return reply(502, {error: 'A comunicação com o Google falhou.'});
  }
}
