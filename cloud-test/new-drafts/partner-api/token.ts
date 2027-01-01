import jwt from 'jsonwebtoken';

export const issuePartnerToken = (partner: object, key: string) =>
  jwt.sign(partner, key, { algorithm: process.env.PARTNER_API_TOKEN_ALG });
