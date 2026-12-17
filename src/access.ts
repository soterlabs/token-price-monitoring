import { createRemoteJWKSet, jwtVerify, type JWTVerifyGetKey } from 'jose';

const issuer = 'https://soterlabs.cloudflareaccess.com';
// Cloudflare Access application AUD for sky.soterlabs.com.
const audience = '90c5fba9e649e3fb2e906251a202afbbf690b7cf8da8eca92362765cedf094fd';
const keys = createRemoteJWKSet(new URL('/cdn-cgi/access/certs', issuer));

export async function hasAccess(token: string | string[] | undefined, getKey: JWTVerifyGetKey = keys) {
  if (typeof token !== 'string') return false;
  try {
    const { payload } = await jwtVerify(token, getKey, {
      issuer,
      audience,
      algorithms: ['RS256'],
      requiredClaims: ['exp'],
    });
    // The login redirect also carries signed metadata for this audience.
    return payload.type === 'app';
  } catch {
    return false;
  }
}
