/*    Copyright 2026 Firewalla Inc.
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
'use strict'

const expect = require('chai').expect;
const NTPRedirectPlugin = require('../sensor/NTPRedirectPlugin.js');

// output taken from chronyc -c sources / authdata on a box, one unreachable NTS source included
const SOURCES = [
  '^,?,2606:4700:f1::1,0,10,0,-,+0.000000000,+0.000000000,0.000000000',
  '^,+,185.125.190.122,2,10,377,873,0.003198273,0.002807556,0.134077385',
  '^,*,91.189.91.112,2,10,377,872,0.005450252,0.005059528,0.136018425',
].join('\n') + '\n';
const AUTHDATA = [
  '2606:4700:f1::1,NTS,0,0,0,4294967295,10,0,0,0',
  '185.125.190.122,NTS,3,30,128,38940,0,0,8,64',
  '91.189.91.112,-,0,0,0,0,0,0,0,0',
].join('\n') + '\n';

describe('NTPRedirectPlugin time source', () => {
  it('picks the selected source only', () => {
    expect(NTPRedirectPlugin.selectedSource(SOURCES)).to.equal('91.189.91.112');
  });

  it('has no selected source before chrony syncs', () => {
    expect(NTPRedirectPlugin.selectedSource(SOURCES.replace(',*,', ',+,'))).to.equal(null);
    expect(NTPRedirectPlugin.selectedSource('')).to.equal(null);
    expect(NTPRedirectPlugin.selectedSource(undefined)).to.equal(null);
  });

  it('reads the mode of the given address, not of the other NTS rows', () => {
    expect(NTPRedirectPlugin.sourceIsNts(AUTHDATA, '185.125.190.122')).to.equal(true);
    expect(NTPRedirectPlugin.sourceIsNts(AUTHDATA, '91.189.91.112')).to.equal(false);
    expect(NTPRedirectPlugin.sourceIsNts(AUTHDATA, '1.2.3.4')).to.equal(false);
  });
});
