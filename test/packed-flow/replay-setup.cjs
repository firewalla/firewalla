'use strict';

const assert = require('node:assert/strict');
const fs = require('node:fs');
const { EventEmitter } = require('node:events');
const path = require('node:path');
const readline = require('node:readline');
const mock = require('mock-require');

module.exports = function setupReplay(socket, enableAlerts) {
const source = path.resolve(__dirname, '../..');
const sourcePath = file => path.join(source, file);
const use = file => require(sourcePath(file));
const stub = (file, value) => mock(sourcePath(file), value);
const no = () => false;
const noop = () => {};
const Empty = class {};
const fixtureLan = { name: 'fixture-lan', uuid: 'fixture-lan' };
const isLan = ip => ip.startsWith('10.23.');
const macFor = ip => '02:00:' + ip.split('.').map(part =>
  Number(part).toString(16).padStart(2, '0').toUpperCase()).join(':');
const events = new EventEmitter();
let errors = 0;
let alarms = 0;
const log = {
  info: noop, warn: noop, debug: noop, verbose: noop, silly: noop,
  error: (...args) => { if (++errors <= 5) console.error(...args); },
};

stub('net2/logger.js', () => log);
const manager = use('util/redis_manager.js');
const client = require('redis').createClient(socket);
manager.getRedisClient = () => client;

// Supply a synthetic LAN and appliance boundaries without loading system services.
stub('net2/SysManager.js', {
  getInterfaceViaIP: ip => isLan(ip) ? fixtureLan : undefined,
  isMyIP: no, isMyIP6: no, isMyMac: no, isMulticastIP4: no, isMyServer: no,
  isLocalOrSearchDomain: no, isOurCloudServer: no, isLocalIP: isLan,
});
stub('net2/Firewalla.js', {
  isMain: no, isApi: no, isTest: () => true, isProduction: () => true,
  isReservedBlockingIP: no,
});
stub('platform/PlatformLoader.js', {
  getPlatform: () => ({ isAuditLogSupported: () => true, isDNSFlowSupported: () => true, getRetentionTimeMultiplier: () => 1 }),
});
const config = use('net2/config.json');
stub('net2/config.js', {
  getConfig: () => config,
  isFeatureOn: name => ['dns_flow', 'dns_flow_record', 'cyber_security'].includes(name),
});
stub('net2/features.js', { getConfig: () => ({ enabled: true }) });
stub('extension/asn/asn.js', { getASN: () => null });
stub('net2/Mode.js', { getSetupModeSync: () => null, isSpoofModeOn: no });
stub('sensor/SensorEventManager.js', { getInstance: () => events });
stub('sensor/SensorLoader.js', { getSensor: () => undefined });
stub('net2/HostManager.js', class {
  getHostFastByMAC() { return null; }
  getHostFast() { return null; }
  getIdentityOrHost() { return null; }
});
stub('net2/HostTool.js', class {
  getMacByIPWithCache(ip) { return macFor(ip); }
  isMonitoring() { return true; }
  isRecordingOn() { return true; }
  getTags() { return {}; }
});
stub('net2/IdentityManager.js', { getIdentityByIP: () => null });
stub('net2/NetworkProfileManager.js', {
  getNetworkProfile: () => ({ policy: { dnsmasq: { dnsCaching: true } } }),
});
stub('net2/IntelTool.js', class { getSSLCertKey(ip) { return `host:ext.x509:${ip}`; } });
stub('hook/DestIPFoundHook.js', class { setConfig() {} async appendNewFlow() { return null; } });
stub('control/DomainUpdater.js', class { updateDomainMapping() {} });
stub('extension/flow/HttpFlow.js', { process: noop });
stub('util/TimeSeries.js', { getTimeSeries: () => ({}), STATS_GRANULARITIES: {} });
stub('alarm/Alarm.js', { SuricataNoticeAlarm: class {} });
stub('alarm/AlarmManager2.js', class { enqueueAlarm() { alarms++; } });
for (const file of [
  'alarm/Policy.js', 'alarm/PolicyManager2.js', 'control/CategoryUpdater.js', 'control/Accounting.js',
  'net2/Identity.js', 'net2/MessageBus.js',
]) stub(file, Empty);
for (const file of [
  'extension/bro/BroNotice.js', 'extension/country/country.js',
  'net2/AuditTool.js', 'net2/FireRouter.js', 'net2/Monitorable.js', 'net2/TagManager.js',
  'util/Layer2.js', 'util/linux.js',
]) stub(file, {});

// Keep callbacks for appliance heartbeats, rotation, and TTL maintenance out of the replay.
const setTimeoutOriginal = global.setTimeout;
const setIntervalOriginal = global.setInterval;
let bro, suricata;
try {
  global.setTimeout = () => undefined;
  global.setInterval = () => undefined;
  bro = use('net2/BroDetect.js');
  if (enableAlerts) suricata = use('net2/SuricataDetect.js');
} finally {
  global.setTimeout = setTimeoutOriginal;
  global.setInterval = setIntervalOriginal;
}

return { client, bro, suricata, isLan, macFor, getErrors: () => errors, getAlarms: () => alarms };
};
