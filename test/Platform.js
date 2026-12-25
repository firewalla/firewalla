/*    Copyright 2016-2026 Firewalla Inc.
 *
 *    This program is free software: you can redistribute it and/or  modify
 *    it under the terms of the GNU Affero General Public License, version 3,
 *    as published by the Free Software Foundation.
 *
 *    This program is distributed in the hope that it will be useful,
 *    but WITHOUT ANY WARRANTY; without even the implied warranty of
 *    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 *    GNU Affero General Public License for more details.
 *
 *    You should have received a copy of the GNU Affero General Public License
 *    along with this program.  If not, see <http://www.gnu.org/licenses/>.
 */
'use strict';

const { expect } = require('chai');
const proxyquire = require('proxyquire');

const ETC_OS_RELEASE = '/etc/os-release';
const USR_OS_RELEASE = '/usr/lib/os-release';

// os-release as shipped on the images, trimmed to the fields around the one under test
const OS_RELEASE = {
  bionic: 'NAME="Ubuntu"\nVERSION="18.04.3 LTS (Bionic Beaver)"\nVERSION_ID="18.04"\nVERSION_CODENAME=bionic\nUBUNTU_CODENAME=bionic\n',
  focal: 'NAME="Ubuntu"\nVERSION_ID="20.04"\nVERSION_CODENAME=focal\nUBUNTU_CODENAME=focal\n',
  jammy: 'NAME="Ubuntu"\nVERSION_ID="22.04"\nVERSION_CODENAME=jammy\nUBUNTU_CODENAME=jammy\n',
  resolute: 'NAME="Ubuntu"\nVERSION_ID="26.04"\nVERSION_CODENAME=resolute\nUBUNTU_CODENAME=resolute\n',
};

// loads Platform.js on top of a virtual filesystem, files is {path: content}
function loadPlatform(files) {
  const errors = [];
  const Platform = proxyquire('../platform/Platform.js', {
    '../net2/logger.js': Object.assign(() => ({
      error: (...args) => errors.push(args.join(' ')),
      warn() {}, info() {}, debug() {}, verbose() {},
    }), { '@noCallThru': true }),
    '../net2/Firewalla.js': { '@noCallThru': true },
    'fs': {
      constants: { F_OK: 0 },
      promises: {},
      existsSync: (path) => path in files,
      readFileSync: (path) => {
        if (!(path in files)) throw new Error(`ENOENT: no such file or directory, open '${path}'`);
        return files[path];
      },
    },
  });
  return { platform: new Platform(), errors };
}

describe('Platform distribution codename', () => {

  describe('getLSBCodeName', () => {
    Object.keys(OS_RELEASE).forEach((codename) => {
      it(`reads ${codename} from /etc/os-release`, () => {
        const { platform, errors } = loadPlatform({ [ETC_OS_RELEASE]: OS_RELEASE[codename] });
        expect(platform.getLSBCodeName()).to.equal(codename);
        expect(errors).to.be.empty;
      });
    });

    it('prefers /etc/os-release over /usr/lib/os-release', () => {
      const { platform } = loadPlatform({ [ETC_OS_RELEASE]: OS_RELEASE.jammy, [USR_OS_RELEASE]: OS_RELEASE.focal });
      expect(platform.getLSBCodeName()).to.equal('jammy');
    });

    it('falls back to /usr/lib/os-release when /etc/os-release is missing', () => {
      const { platform, errors } = loadPlatform({ [USR_OS_RELEASE]: OS_RELEASE.focal });
      expect(platform.getLSBCodeName()).to.equal('focal');
      expect(errors).to.be.empty;
    });

    it('strips the quotes of a quoted value', () => {
      const double = loadPlatform({ [ETC_OS_RELEASE]: 'VERSION_CODENAME="bionic"\n' });
      expect(double.platform.getLSBCodeName()).to.equal('bionic');
      const single = loadPlatform({ [ETC_OS_RELEASE]: "VERSION_CODENAME='bionic'\n" });
      expect(single.platform.getLSBCodeName()).to.equal('bionic');
    });

    it('does not take UBUNTU_CODENAME for VERSION_CODENAME', () => {
      const { platform } = loadPlatform({ [ETC_OS_RELEASE]: 'UBUNTU_CODENAME=focal\nVERSION_CODENAME=jammy\n' });
      expect(platform.getLSBCodeName()).to.equal('jammy');
    });

    it('returns an empty string and logs when neither file exists', () => {
      const { platform, errors } = loadPlatform({});
      expect(platform.getLSBCodeName()).to.equal('');
      expect(errors).to.have.lengthOf(1);
      expect(errors[0]).to.include(USR_OS_RELEASE);
    });

    it('returns an empty string and logs when the file has no VERSION_CODENAME', () => {
      const { platform, errors } = loadPlatform({ [ETC_OS_RELEASE]: 'NAME="Ubuntu"\nUBUNTU_CODENAME=focal\n' });
      expect(platform.getLSBCodeName()).to.equal('');
      expect(errors).to.have.lengthOf(1);
      expect(errors[0]).to.include(ETC_OS_RELEASE);
    });
  });

  describe('isUbuntu18 / isUbuntu20 / isUbuntu22', () => {
    const expected = {
      bionic: [true, false, false],
      focal: [false, true, false],
      jammy: [false, false, true],
      resolute: [false, false, false],
    };
    Object.keys(expected).forEach((codename) => {
      it(`${codename}`, () => {
        const { platform } = loadPlatform({ [ETC_OS_RELEASE]: OS_RELEASE[codename] });
        expect([platform.isUbuntu18(), platform.isUbuntu20(), platform.isUbuntu22()]).to.deep.equal(expected[codename]);
      });
    });

    it('all false when the codename is unknown', () => {
      const { platform } = loadPlatform({});
      expect([platform.isUbuntu18(), platform.isUbuntu20(), platform.isUbuntu22()]).to.deep.equal([false, false, false]);
    });
  });

  describe('getSharedObjectsPath', () => {
    it('ends with the distribution codename', async () => {
      const { platform } = loadPlatform({ [ETC_OS_RELEASE]: OS_RELEASE.jammy });
      platform.__dirname = '/home/pi/firewalla/platform/gold';
      expect(await platform.getSharedObjectsPath()).to.equal('/home/pi/firewalla/platform/gold/files/shared_objects/jammy');
    });
  });
});
