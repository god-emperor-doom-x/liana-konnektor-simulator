const tls = require('tls');

module.exports = (host) => tls.connect({ host, port: 8443, minVersion: process.env.ORDERS_BILLING_TLS_MIN });
