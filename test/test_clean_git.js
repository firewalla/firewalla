'use strict';

const chai = require('chai');
const expect = chai.expect;
const fs = require('fs');
const os = require('os');
const path = require('path');
const { spawnSync } = require('child_process');

describe('scripts/clean_git.sh', () => {
  it('removes tmp_pack left behind by a failed repack', () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'clean_git_'));
    const bin = path.join(dir, 'bin');
    const repo = path.join(dir, 'repo');
    fs.mkdirSync(bin);
    fs.mkdirSync(path.join(repo, '.git/objects/pack'), { recursive: true });
    // fake git: reports master, and repack fails after leaving a tmp_pack
    fs.writeFileSync(path.join(bin, 'git'), `#!/bin/bash
if [ "$1" = rev-parse ]; then echo master; exit 0; fi
if [ "$1" = repack ]; then echo partial > .git/objects/pack/tmp_pack_abc123; exit 1; fi
`, { mode: 0o755 });

    const res = spawnSync('bash', [path.join(__dirname, '../scripts/clean_git.sh'), repo], {
      env: Object.assign({}, process.env, {
        PATH: bin + ':' + process.env.PATH,
        FREE_SPACE_HOME_LOW: '0',
        FREE_SPACE_HOME_HIGH: '999999999999'
      })
    });
    expect(res.status).to.equal(1);
    expect(fs.readdirSync(path.join(repo, '.git/objects/pack'))).to.deep.equal([]);
    fs.rmSync(dir, { recursive: true, force: true });
  });
});
