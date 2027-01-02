import { createRemoteJWKSet, jwtVerify } from 'jose';

const keys = createRemoteJWKSet(new URL('https://login.example.com/.well-known/jwks.json'));

export const checkLogin = (token: string) =>
  jwtVerify(token, keys, { issuer: 'https://login.example.com', algorithms: ['RS256', 'ML-DSA-65'] });
