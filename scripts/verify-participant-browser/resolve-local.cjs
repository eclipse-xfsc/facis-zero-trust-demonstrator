'use strict';
// Preload for a workstation check: *.zt74.test resolves to 127.0.0.1 (the port-forwarded TLS front).
const dns = require('node:dns');
const lookup = dns.lookup;
dns.lookup = (host, options, callback) => {
  if (typeof options === 'function') { callback = options; options = {}; }
  if (!/\.zt74\.test$/.test(host)) return lookup(host, options, callback);
  return options && options.all ? callback(null, [{address: '127.0.0.1', family: 4}]) : callback(null, '127.0.0.1', 4);
};
