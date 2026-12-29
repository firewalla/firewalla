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

const DomainTrie = require('../util/DomainTrie.js');

describe('DomainTrie', () => {
  let trie;

  beforeEach(() => {
    trie = new DomainTrie();
  });

  afterEach(() => {
    // keep a failing test from polluting the rest of the mocha process
    delete Object.prototype.exactMatchValues;
    delete Object.prototype.suffixMatchValues;
  });

  it('matches suffix, exact and wildcard entries', () => {
    trie.add('suffix.com', 'suffix');
    trie.add('exact.com', 'exact', false);
    trie.add('*.wildcard.com', 'wildcard');

    expect([...trie.find('a.suffix.com')]).to.deep.equal(['suffix']);
    expect([...trie.find('exact.com')]).to.deep.equal(['exact']);
    expect(trie.find('a.exact.com')).to.equal(null);
    expect([...trie.find('a.wildcard.com')]).to.deep.equal(['wildcard']);
    expect(trie.find('other.com')).to.equal(null);
  });

  for (const label of ['constructor', '__proto__', 'toString']) {
    it(`does not match an unknown domain with label ${label}`, () => {
      trie.add('example.com', 'example');

      expect(trie.find(label)).to.equal(null);
      expect(trie.find(`a.${label}`)).to.equal(null);
      expect([...trie.find(`a.${label}.example.com`)]).to.deep.equal(['example']);
    });

    it(`stores and finds a domain with label ${label}`, () => {
      trie.add(label, 'top', false);
      trie.add(`foo.${label}`, 'sub', false);

      expect([...trie.find(label)]).to.deep.equal(['top']);
      expect([...trie.find(`foo.${label}`)]).to.deep.equal(['sub']);
    });
  }

  it('does not write to Object.prototype when a __proto__ label matches a wildcard', () => {
    trie.add('*.example.com', 'wildcard');

    expect([...trie.find('__proto__.example.com')]).to.deep.equal(['wildcard']);
    expect(Object.keys(Object.prototype)).to.deep.equal([]);
  });
});
