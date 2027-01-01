import { verifyAccessToken } from '@example/session';

export const readSession = (token: string) => verifyAccessToken(token);
