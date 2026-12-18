'use strict';
// Private settings dependency. Use one writer on persistent storage, including rollouts.
// Provision the initial file explicitly. Missing state is never an empty history.
const fs = require('node:fs');
const path = require('node:path');
const {randomUUID} = require('node:crypto');
const limit = 2 * 1024 * 1024;
const invalid = () => { throw Error('CFG-PROVIDER-UNAVAILABLE'); };
module.exports = function createGovernedJournal(filename) {
  let previous;
  function read() {
    if (typeof filename !== 'string' || !path.isAbsolute(filename)) invalid();
    const stat = fs.lstatSync(filename);
    if (!stat.isFile() || stat.size > limit || stat.nlink !== 1 ||
        (process.platform !== 'win32' && (stat.mode & 0o077))) invalid();
    return fs.readFileSync(filename,'utf8');
  }
  return Object.freeze({
    load() {
      previous = read();
      return JSON.parse(previous);
    },
    save(snapshot) {
      const next = JSON.stringify(snapshot)+'\n';
      if (Buffer.byteLength(next) > limit || previous === undefined || read() !== previous) invalid();
      if (next === previous) return true;
      const dir = path.dirname(filename);
      const temp = path.join(dir,'.publication-'+randomUUID());
      const fd = fs.openSync(temp,'wx',0o600);
      try {
        try {
          fs.writeFileSync(fd,next);
          fs.fsyncSync(fd);
        } finally { fs.closeSync(fd); }
        fs.renameSync(temp,filename);
        if (process.platform !== 'win32') {
          const directory = fs.openSync(dir,'r');
          try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
        }
        previous = next;
        return true;
      } finally { fs.rmSync(temp,{force:true}); }
    }
  });
};
