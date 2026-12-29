/*    Copyright 2016 - 2023 Firewalla INC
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

const { canonicalize } = require('../util/UrlHash.js');

describe('UrlHash.canonicalize', () => {
  it('expands a domain to its parent domains', () => {
    expect(canonicalize('a.evil.example')).to.deep.equal(['a.evil.example/', 'evil.example/']);
  });

  it('does not expand an IPv4 address', () => {
    expect(canonicalize('1.2.3.4')).to.deep.equal(['1.2.3.4/']);
    expect(canonicalize('http://1.2.3.4:8080/')).to.deep.equal(['1.2.3.4:8080/']);
  });

  it('expands a domain that contains an IPv4 address', () => {
    expect(canonicalize('1.2.3.4.evil.example')).to.include('evil.example/');
    expect(canonicalize('1.2.3.4.evil.example')).to.include('1.2.3.4.evil.example/');
    expect(canonicalize('evil.1.2.3.4.example.com')).to.include('example.com/');
  });

  // callers pass host + uri, the result has to match the one of the full url
  for (const url of [
    'evil.example/p',
    'evil.example/p?x=a:b',
    'evil.example/a:b',
    'evil.example/p?u=http://b.com/',
    'evil.example:8080/p',
  ]) {
    it(`keeps the host of ${url} without a scheme`, () => {
      expect(canonicalize(url)).to.deep.equal([url]);
      expect(canonicalize(`http://${url}`)).to.deep.equal([url]);
      expect(canonicalize(`HTTPS://${url}`)).to.deep.equal([url]);
    });
  }

  it('does not turn an IPv6 address into a wrong name', () => {
    expect(canonicalize('2001:db8::1')).to.deep.equal([]);
  });
});
