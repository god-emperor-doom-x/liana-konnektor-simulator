const tls = require('tls');

module.exports = (host) => tls.connect({ host, port: 5671, minVersion: process.env.ORDERS_QUEUE_TLS_MIN });
