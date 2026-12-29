# SPDX-License-Identifier: AGPL-3.0-only
"""Offline producer tests. No privileged calls or access to actual network rules."""
import importlib.util
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location(
    'wan_counter', Path(__file__).resolve().parents[1] / 'scripts/wan_counter.py')
wc = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wc)


class FakeTables:
    def __init__(self):
        self.rules = {tool: {} for tool in wc.FAMILIES}
        self.changes = []
        self.fault = None
        self.extra = ''
        self.before = {}

    def __call__(self, tool, *args):
        table = self.rules[tool]
        if args == ('-v', '-S'):
            output = ['-P PREROUTING ACCEPT -c 12 456', '-P POSTROUTING ACCEPT -c 4 123']
            output.append(self.before.get(tool, ''))
            for args, size in table.items():
                text = '-A ' + ' '.join(args[:-1]) + ' "' + args[-1] + '"'
                output.append(text + ' -c 20 ' + str(size) if tool == 'iptables'
                              else '[15:{}] '.format(size) + text)
            return '\n'.join(output) + '\n-A PREROUTING -j OTHER\n' + self.extra
        if self.fault == (tool, args[0], args[1]):
            raise RuntimeError('Simulated tool failure')
        self.changes.append((tool, args))
        if args[0] == '-D':
            del table[args[1:]]
        elif args[0] == '-I' and args[2] == '1':
            assert args[3] in ('-i', '-o') and args[4] == 'bond0'
            assert args[5:8] == ('-m', 'comment', '--comment') and len(args) == 9
            self.before.pop(tool, None)
            table[(args[1], *args[3:])] = 0
        else:
            raise AssertionError('Unexpected operation')


class Producer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.xt = FakeTables()
        for ctx in (patch.object(wc, 'RUN', self.root), patch.object(wc, 'xt', self.xt),
                    patch.object(wc.socket, 'if_nametoindex', return_value=7)):
            ctx.start()
            self.addCleanup(ctx.stop)
        self.c = wc.Counter('bond0')

    def doc(self):
        return json.loads(self.c.output.read_text())

    def test_exact_dual_stack(self):
        self.c.sample()
        prev = self.doc()
        self.assertRegex(prev['generation'], '^[0-9a-f]{24}$')
        self.assertEqual((prev['version'], prev['name'], prev['index']), (1, 'bond0', 7))
        self.assertEqual(self.c.output.stat().st_mode & 0o777, 0o644)
        self.assertEqual(self.c.owner.stat().st_mode & 0o777, 0o600)
        for i, table in enumerate(self.xt.rules.values()):
            for rule in table:
                table[rule] = i + (1000 if rule[0] == 'PREROUTING' else 200)
        self.c.sample()
        current = self.doc()
        self.assertEqual((current['rxBytes'], current['txBytes']), (2001, 401))
        self.assertEqual(prev['generation'], current['generation'])
        self.assertGreaterEqual(current['timestamp'], prev['timestamp'])
        self.assertEqual(len(self.xt.changes), 4)
        self.assertFalse(any('-j' in args for _, args in self.xt.changes))

    def test_command_counter_positions(self):
        row = '-A PREROUTING -i bond0 -m comment --comment tag'.split()
        for index in (0, 2, 4, len(row)):
            fields = row[:index] + ['-c', '123', '9234567890'] + row[index:]
            self.assertEqual(wc.parse_rule(' '.join(fields)), (row, 9234567890))
        with self.assertRaises(RuntimeError):
            wc.parse_rule(' '.join(row) + ' -c 33 22 -c 44 33')

    def test_rule_order_after_service_restart(self):
        self.c.sample()
        first = self.doc()['generation']
        self.xt.before['ip6tables'] = '-A PREROUTING -i eth7 -m comment --comment another'
        self.c.sample()
        self.assertEqual(len(self.xt.changes), 4)
        self.xt.before['iptables'] = '[1:88] -A POSTROUTING -j SOME_CHAIN'
        self.c.sample()
        self.assertNotEqual(first, self.doc()['generation'])
        self.assertEqual(len(self.xt.changes), 6)
        self.assertEqual([args[0] for tool, args in self.xt.changes[-2:]], ['-D', '-I'])
        self.assertTrue(all(args[1] == 'POSTROUTING' for tool, args in self.xt.changes[-2:]))

    def test_incomplete_policy(self):
        with patch.object(wc, 'xt', return_value='-P PREROUTING ACCEPT -c 0 0'):
            with self.assertRaisesRegex(RuntimeError, 'base chain'):
                self.c.sample()
        self.assertFalse(self.xt.changes)

    def test_restart_and_repair(self):
        self.c.sample()
        first = self.doc()['generation']
        self.c = wc.Counter('bond0')
        self.c.sample()
        second = self.doc()['generation']
        self.assertNotEqual(first, second)
        self.assertEqual(len(self.xt.changes), 4)
        self.xt.rules['ip6tables'].popitem()
        self.c.sample()
        self.assertNotEqual(second, self.doc()['generation'])
        self.assertEqual(len(self.xt.changes), 5)
        self.assertEqual(len(self.xt.rules['ip6tables']), 2)

    def test_single_family_reset_even_if_aggregate_increases(self):
        self.c.sample()
        v4, v6 = self.xt.rules.values()
        v4[next(iter(v4))] = 9
        self.c.sample()
        prev = self.doc()['generation']
        v4[next(iter(v4))] = 0
        v6[next(iter(v6))] = 20
        self.c.sample()
        self.assertNotEqual(prev, self.doc()['generation'])

    def test_recreated_interface(self):
        self.c.sample()
        prev = self.doc()['generation']
        wc.socket.if_nametoindex.return_value = 8
        self.c.sample()
        self.assertNotEqual(prev, self.doc()['generation'])
        wc.socket.if_nametoindex.side_effect = [8, 9]
        with self.assertRaisesRegex(RuntimeError, 'Interface changed'):
            self.c.sample()
        self.assertEqual(self.doc()['index'], 8)

    def test_install_partial_failure_rolls_back(self):
        self.xt.fault = ('ip6tables', '-I', 'POSTROUTING')
        with self.assertRaisesRegex(RuntimeError, 'Simulated'):
            self.c.sample()
        self.assertFalse(any(self.xt.rules.values()))
        self.assertFalse(self.c.output.exists())
        self.xt.fault = None
        self.c.sample()
        self.c.remove()
        self.assertFalse(self.c.owner.exists())

    def test_malformed_and_duplicate_rules(self):
        self.c.sample()
        args = next(iter(self.xt.rules['iptables']))
        for suffix in ('', ' -j ACCEPT', ' -p tcp'):
            self.xt.extra = '[0:0] -A ' + ' '.join(args) + suffix
            with self.assertRaises(RuntimeError):
                self.c.remove()
        self.assertEqual(len(self.xt.changes), 4)

    def test_tamper_and_owner_loss(self):
        self.c.sample()
        self.c.owner.write_text('bad')
        with self.assertRaisesRegex(RuntimeError, 'ownership'):
            self.c.sample()
        self.c.owner.unlink()
        self.c.output.unlink()
        with self.assertRaisesRegex(RuntimeError, 'ownership'):
            self.c.remove()
        self.assertEqual(len(self.xt.changes), 4)

    def test_reversible_cleanup_after_interruption(self):
        self.c.sample()
        self.xt.fault = ('ip6tables', '-D', 'PREROUTING')
        with self.assertRaisesRegex(RuntimeError, 'Simulated'):
            self.c.remove()
        self.assertTrue(self.c.owner.is_file())
        self.xt.fault = None
        self.c.remove()
        self.c.remove()
        self.assertFalse(any(self.xt.rules.values()))
        self.assertFalse(self.c.output.exists())
        self.assertFalse(self.c.owner.exists())

    def test_check_is_read_only(self):
        with patch.object(wc.sys, 'argv', ['counter', 'check', 'bond0']), \
             patch.object(wc.os, 'geteuid', return_value=0), patch.object(wc.os, 'umask'), \
             patch.object(wc, 'RUN', self.root / 'absent'):
            wc.main()
        self.assertFalse(list(self.root.iterdir()))
        self.assertFalse(self.xt.changes)

    def test_reject_bad_paths_and_names(self):
        for name in ('../test', 'foo+', 'bond/0', 'bad name', '-p', 'a'*16, ''):
            with self.assertRaises(RuntimeError):
                wc.Counter(name)
        other = self.root / 'other'
        other.write_text('original')
        self.c.output.symlink_to(other)
        with self.assertRaises(RuntimeError):
            self.c.sample()
        self.assertEqual(other.read_text(), 'original')
        self.assertFalse(self.xt.changes)
        self.c.output.unlink()
        self.c.owner.write_text('a'*24)
        self.c.owner.chmod(0o666)
        with self.assertRaises(RuntimeError):
            self.c.sample()

    def test_writer_lock(self):
        with self.c.writer():
            with self.assertRaises(BlockingIOError):
                with wc.Counter('bond0').writer():
                    self.fail('second writer acquired lock')

    def test_stop_removes_snapshot(self):
        with patch.object(wc.time, 'sleep', side_effect=SystemExit(0)):
            with self.assertRaises(SystemExit):
                self.c.serve()
        self.assertFalse(self.c.output.exists())
        self.assertTrue(self.c.owner.exists())
        self.c.remove()
        self.assertFalse(any(self.xt.rules.values()))

    def test_malformed_counters_and_overflow(self):
        self.c.sample()
        v4 = self.xt.rules['iptables']
        for n in (-1, wc.MAX_JS + 1):
            v4[next(iter(v4))] = n
            with self.assertRaises(RuntimeError):
                self.c.sample()
            self.assertEqual(self.doc()['rxBytes'], 0)


if __name__ == '__main__':
    unittest.main()
