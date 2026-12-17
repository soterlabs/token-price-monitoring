import assert from 'node:assert/strict';
import test from 'node:test';
import { generateKeyPair, SignJWT } from 'jose';
import { hasAccess } from '../src/access.js';

test('each market accepts only its own signed application tokens', async () => {
  const { privateKey, publicKey } = await generateKeyPair('RS256');
  const getKey = async () => publicKey;
  const claims = {
    iss: 'https://soterlabs.cloudflareaccess.com',
    aud: ['90c5fba9e649e3fb2e906251a202afbbf690b7cf8da8eca92362765cedf094fd'],
    type: 'app',
    exp: Math.floor(Date.now() / 1000) + 60,
  };
  const sign = (changes = {}) =>
    new SignJWT({ ...claims, ...changes }).setProtectedHeader({ alg: 'RS256' }).sign(privateKey);

  const valid = await sign();
  const stusds = await sign({ aud: ['6901094cd10036f839f8b96a060257dfc3e556a7c38cbbc5aa231d533801d020'] });
  assert.ok(await hasAccess('stusds', stusds, getKey));
  assert.ok(!(await hasAccess('sky', stusds, getKey)));
  assert.ok(!(await hasAccess('stusds', valid, getKey)));
  assert.ok(await hasAccess('sky', valid, getKey));
  assert.ok(!(await hasAccess('sky', undefined, getKey)));
  assert.ok(!(await hasAccess('sky', valid, async () => (await generateKeyPair('RS256')).publicKey)));
  for (const changes of [{ aud: ['other'] }, { iss: 'other' }, { type: 'meta' }, { exp: 1 }, { exp: undefined }]) {
    assert.ok(!(await hasAccess('sky', await sign(changes), getKey)));
  }
});
