#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Opt-in IP byte counters for a routed Linux WAN. Requires Python 3.8+ and root.

Preflight with 'check IFNAME', supervise 'run IFNAME', stop before 'remove IFNAME'.
Each IP family gets two targetless mangle rules. Exact interface names select the
routed parent, excluding its VLAN children. Counters include local IP traffic,
exclude L2 overhead and miss paths that bypass the kernel IP hooks. No packet
capture, marking, verdicts, counter resets or chain flushes.
"""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import secrets
import shlex
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

RUN = Path('/run/fw-wan-counters')
FAMILIES = ('iptables', 'ip6tables')
HOOKS = {'rx': ('PREROUTING', '-i'), 'tx': ('POSTROUTING', '-o')}
MAX_JS = (1 << 53) - 1


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def xt(tool, *args):
    binary = next((p + tool for p in ('/usr/sbin/', '/sbin/', '/usr/bin/')
                   if os.access(p + tool, os.X_OK)), None)
    require(binary, tool + ' not installed')
    proc = subprocess.run([binary, '-w', '2', '-t', 'mangle', *args], capture_output=True,
                          timeout=6, env={'LC_ALL': 'C', 'PATH': '/usr/sbin:/usr/bin:/sbin:/bin'})
    if proc.returncode:
        raise RuntimeError(tool + ' failed: ' + proc.stderr.decode(errors='replace')[:240])
    return proc.stdout.decode(errors='replace')


def secure(path, directory=False):
    try:
        st = path.lstat()
    except FileNotFoundError:
        return False
    kind = stat.S_ISDIR(st.st_mode) if directory else stat.S_ISREG(st.st_mode) and st.st_nlink == 1
    require(kind and st.st_uid == os.geteuid() and not st.st_mode & 0o022 and path.resolve() == path,
            'Unsafe WAN counter path ' + str(path))
    return True


def publish(path, text, mode):
    secure(path)
    with tempfile.NamedTemporaryFile(mode='w', dir=str(RUN), delete=False) as tmp:
        try:
            tmp.write(text)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def parse_rule(line):
    # Accept exactly one packet and byte pair, with either xtables spelling.
    words = shlex.split(line)
    prefix = re.fullmatch(r'\[([0-9]+):([0-9]+)\]', words[0])
    if prefix:
        return words[1:], int(prefix[2])
    require(words.count('-c') == 1, 'Missing or duplicate xtables counters')
    pos = words.index('-c')
    require(len(words) > pos + 2 and words[pos+1].isdigit() and words[pos+2].isdigit(),
            'Invalid xtables counters')
    return words[:pos] + words[pos+3:], int(words[pos+2])


class Counter:
    def __init__(self, name):
        require(re.fullmatch(r'[a-zA-Z0-9_][a-zA-Z0-9_.-]{0,14}', name), 'Invalid interface name')
        self.name = name
        self.prefix = 'fw-wan-v1-' + name.encode('ascii').hex() + '-'
        self.output = RUN / (name + '.json')
        self.owner = RUN / ('.' + name + '.owner')
        self.prev = None
        self.generation = None

    def token(self):
        if not secure(self.owner):
            require(not secure(self.output), 'Unowned counter snapshot')
            return None
        value = self.owner.read_text()
        require(re.fullmatch('[0-9a-f]{24}', value), 'Invalid counter ownership marker')
        return value

    def rule(self, key, token):
        chain, direction = HOOKS[key]
        return [chain, direction, self.name, '-m', 'comment', '--comment', self.prefix + token + '-' + key]

    def inspect(self, token):
        counts = {}
        for tool in FAMILIES:
            policies, jumped = set(), set()
            for line in xt(tool, '-v', '-S').splitlines():
                if self.prefix not in line:
                    parts = line.split()
                    if parts and parts[0].startswith('['):
                        parts = parts[1:]
                    if len(parts) >= 3:
                        if parts[0] == '-P':
                            policies.add(parts[1])
                        if parts[0] == '-A' and ('-j' in parts or '-g' in parts):
                            jumped.add(parts[1])
                    continue
                require(token, 'Existing counter rule has no ownership marker')
                words, value = parse_rule(line)
                key = next((k for k in HOOKS if words == ['-A'] + self.rule(k, token)), None)
                require(key and (tool, key) not in counts, 'Duplicate or changed WAN counter rule')
                # A service restart may put a terminating rule ahead of us.
                # Other targetless observers can share the head of a chain.
                counts[tool, key] = None if HOOKS[key][0] in jumped else value
            require(all(chain in policies for chain, _ in HOOKS.values()),
                    'Missing ' + tool + ' mangle base chain')
        return counts

    def ensure(self):
        token = self.token()
        counts = self.inspect(token)
        if not token:
            token = secrets.token_hex(12)
            publish(self.owner, token, 0o600)
        added = []
        try:
            for tool in FAMILIES:
                for key in HOOKS:
                    if counts.get((tool, key)) is None:
                        chain, *match = self.rule(key, token)
                        if (tool, key) in counts:
                            xt(tool, '-D', chain, *match)
                        xt(tool, '-I', chain, '1', *match)
                        added.append((tool, key))
            if added:
                self.prev = None
                counts = self.inspect(token)
                require(len(counts) == 4 and None not in counts.values(), 'Incomplete WAN counter installation')
        except BaseException:
            # Never delete by ordinal. Remove only the exact rules just added.
            for tool, key in reversed(added):
                with contextlib.suppress(RuntimeError, OSError, subprocess.TimeoutExpired):
                    xt(tool, '-D', *self.rule(key, token))
            raise
        return counts

    def sample(self):
        index = socket.if_nametoindex(self.name)
        counts = self.ensure()
        require(index == socket.if_nametoindex(self.name), 'Interface changed during sample')
        if (self.prev is None or index != self.prev[0] or
                any(counts[k] < self.prev[1][k] for k in counts)):
            self.generation = secrets.token_hex(12)
        self.prev = (index, counts)
        rx, tx = (sum(counts[tool, key] for tool in FAMILIES) for key in ('rx', 'tx'))
        require(max(rx, tx) <= MAX_JS, 'WAN counter exceeds safe integer range')
        sample = dict(version=1, name=self.name, index=index, generation=self.generation,
                      rxBytes=rx, txBytes=tx, timestamp=time.time_ns() // 1000000)
        publish(self.output, json.dumps(sample) + '\n', 0o644)

    def remove(self):
        token = self.token()
        for tool, key in self.inspect(token):
            xt(tool, '-D', *self.rule(key, token))
        require(not self.inspect(token), 'WAN counters still present')
        for path in (self.output, self.owner):
            if secure(path):
                path.unlink()

    @contextlib.contextmanager
    def writer(self):
        lock = RUN / ('.' + self.name + '.lock')
        secure(lock)
        with lock.open('a') as fd:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            yield

    def serve(self):
        try:
            while True:
                self.sample()
                time.sleep(1)
        finally:
            if secure(self.output):
                self.output.unlink()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=['check', 'run', 'remove'])
    parser.add_argument('name')
    args = parser.parse_args()
    require(os.geteuid() == 0, 'Run the counter provider as root')
    os.umask(0o022)
    counter = Counter(args.name)
    exists = secure(RUN, directory=True)
    if exists:
        secure(counter.output)
    if args.action == 'check':
        socket.if_nametoindex(args.name)
        counter.inspect(counter.token())
        print('WAN counter read-only preflight passed for', args.name)
        return
    if not exists:
        if args.action == 'remove':
            return
        RUN.mkdir(mode=0o755, exist_ok=True)
        require(secure(RUN, directory=True), 'Missing runtime directory')
    with counter.writer():
        if args.action == 'remove':
            counter.remove()
        else:
            signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
            counter.serve()


if __name__ == '__main__':
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as error:
        sys.exit('WAN counter stopped. ' + str(error))
