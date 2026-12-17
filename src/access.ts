import type { MarketId } from './config.js';
import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose';

const issuer = 'https://soterlabs.cloudflareaccess.com';
// Select the Access audience from the deployment, never from client headers.
const audiences = {
  sky: '90c5fba9e649e3fb2e906251a202afbbf690b7cf8da8eca92362765cedf094fd',
  stusds: '6901094cd10036f839f8b96a060257dfc3e556a7c38cbbc5aa231d533801d020',
} satisfies Record<MarketId, string>;
const keys = createRemoteJWKSet(new URL('/cdn-cgi/access/certs', issuer));

export async function hasAccess(market: MarketId, token: string | string[] | undefined, getKey: JWTVerifyGetKey = keys) {
  if (typeof token !== 'string') return false;
  try {
    const { payload } = await jwtVerify(token, getKey, {
      issuer,
      audience: audiences[market],
      algorithms: ['RS256'],
      requiredClaims: ['exp'],
    });
    // The login redirect also carries signed metadata for this audience.
    return payload.type === 'app';
  } catch {
    return false;
  }
}
