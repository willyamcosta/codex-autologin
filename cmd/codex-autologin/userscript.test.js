'use strict';

const assert = require('node:assert/strict');
const { execFileSync } = require('node:child_process');
const test = require('node:test');
const vm = require('node:vm');

const script = execFileSync('go', ['run', './cmd/codex-autologin', 'userscript'], { encoding: 'utf8' });
const token = '__Secure-next-auth.session-token';
const previousEmail = 'previous@example.test';
const selectedEmail = 'selected@example.test';

async function runSync(previousCookies, selectedCookies, firstSession) {
    const jar = new Map(Object.entries(previousCookies));
    const writes = [];
    const expected = Object.entries(selectedCookies);
    const names = [...new Set([token, ...jar.keys(), ...Object.keys(selectedCookies)])];
    const banner = { style: {}, textContent: '' };
    let calls = 0;
    const context = {
        console,
        setTimeout() {},
        location: {},
        document: {
            getElementById() { return banner; },
            createElement() { return banner; },
            documentElement: { appendChild() {} },
        },
        async fetch() {
            calls++;
            let value = firstSession;
            if (calls > 1) {
                const actual = [...jar.entries()].filter(([name]) => name === token || name.startsWith(token + '.'));
                const valid = actual.length === expected.length && expected.every(([name, value]) => jar.get(name) === value);
                value = valid ? { user: { email: selectedEmail }, accessToken: 'valid' } : {};
            }
            return { status: 200, async json() { return value; } };
        },
        GM_cookie: {
            set(details, callback) {
                if (details.httpOnly) return callback('HTTP-only cookie access is not allowed in settings');
                writes.push(details.name);
                jar.set(details.name, details.value);
                callback(null);
            },
            delete(details, callback) {
                jar.delete(details.name);
                callback(null);
            },
            list(_details, callback) { callback([], null); },
        },
        GM_xmlhttpRequest({ onload }) {
            onload({
                status: 200,
                responseHeaders: `x-codex-account: ${selectedEmail}\r\nx-codex-session-cookies: ${names.join(',')}\r\n`,
                responseText: JSON.stringify(expected.map(([name, value]) => ({ name, value }))),
            });
        },
    };
    vm.runInNewContext(script, context);
    await new Promise(resolve => setImmediate(resolve));
    return { jar, writes, banner: banner.textContent };
}

test('removes obsolete session chunks before switching accounts', async () => {
    const oldCookies = { [`${token}.0`]: 'old0', [`${token}.1`]: 'old1', [`${token}.2`]: 'old2' };
    const newCookies = { [`${token}.0`]: 'new0', [`${token}.1`]: 'new1' };
    const result = await runSync(oldCookies, newCookies, { user: { email: previousEmail }, accessToken: 'old' });
    assert.equal(result.jar.has(`${token}.2`), false);
    assert.match(result.banner, /Logged in as/);
});

test('removes an old unchunked token when switching to chunks', async () => {
    const result = await runSync({ [token]: 'old' }, { [`${token}.0`]: 'new' }, { user: { email: previousEmail }, accessToken: 'old' });
    assert.equal(result.jar.has(token), false);
    assert.match(result.banner, /Logged in as/);
});

test('removes old chunks when switching to an unchunked token', async () => {
    const result = await runSync({ [`${token}.0`]: 'old' }, { [token]: 'new' }, { user: { email: previousEmail }, accessToken: 'old' });
    assert.equal(result.jar.has(`${token}.0`), false);
    assert.match(result.banner, /Logged in as/);
});

for (const [name, firstSession] of [
    ['error', { user: { email: selectedEmail }, accessToken: 'expired', error: 'session expired' }],
    ['missing access token', { user: { email: selectedEmail } }],
]) {
    test(`resynchronizes a session with ${name}`, async () => {
        const result = await runSync({}, { [token]: 'new' }, firstSession);
        assert.ok(result.writes.includes(token));
        assert.match(result.banner, /Logged in as/);
    });
}
