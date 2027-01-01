import https from 'https';
import { app, cert, key } from './app';

https.createServer({ key, cert, minVersion: process.env.PARTNER_API_TLS_MIN }, app).listen(8443);
