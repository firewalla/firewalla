/*    Copyright 2016-2025 Firewalla Inc.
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

let chai = require('chai');
let expect = chai.expect;
const { exec } = require('child-process-promise');
const fs = require('fs').promises;
const FreeRadiusSensor = require("../sensor/FreeRadiusSensor.js")
const rclient = require('../util/redis_manager.js').getRedisClient();

let freeradius = require("../extension/freeradius/freeradius.js");
const f = require('../net2/Firewalla.js');

const radiusConfig = {
  clients: [
    { name: "test1", ipaddr: "172.16.0.0/12", secret: "123", require_msg_auth: "yes" },
    {},
  ],
  users: [{ username: "jack", passwd: "e0fba38268d0ec66ef1cb452d5885e53", vlan: "11", tag: "admin" }, { username: "tom", passwd: "ABC", tag: "common" }, {}],
}

const radiusConfig2 = {
  clients: [
    { name: "test1", ipaddr: "172.16.0.0/12", secret: "test123-3", require_msg_auth: "yes" },
    { name: "test2", ipaddr: "192.168.0.0/16", secret: "test123-3", require_msg_auth: "yes" },
  ],
  users: [{ username: "jack", passwd: "hello", vlan: "12", tag: "admin" }, { username: "tom", passwd: "pass123", tag: "common" }],
}

describe.skip('Test freeradius service', function () {
  this.timeout(30000);

  before(async () => {
    await exec(`rm -rf ${f.getRuntimeInfoFolder()}/docker/freeradius.bak`).catch(e => { });
    await exec(`mv ${f.getRuntimeInfoFolder()}/docker/freeradius ${f.getRuntimeInfoFolder()}/docker/freeradius.bak`).catch(e => { });
    await exec(`mkdir -p ${f.getRuntimeInfoFolder()}/docker/freeradius/wpa3`).catch(e => { });
  });

  after(async () => {
    await exec(`rm -rf ${f.getRuntimeInfoFolder()}/docker/freeradius`).catch(e => { });
    await exec(`mv ${f.getRuntimeInfoFolder()}/docker/freeradius.bak ${f.getRuntimeInfoFolder()}/docker/freeradius`).catch(e => { });
  });

  it('should prepare radius image', async () => {
    await freeradius.prepareImage();
  });

  it('should check radius image', async () => {
    await freeradius._checkImage();
  });

  it('should start docker', async () => {
    expect(await freeradius.startDockerDaemon()).to.be.true;
  });

  it('should start radius container', async () => {
    await freeradius.startServer(radiusConfig);
    expect(freeradius.running).to.be.true;
    expect(await freeradius.isListening()).to.be.true;
  });

  it('should reconfigure radius container', async () => {
    await freeradius.reconfigServer(radiusConfig2, {});
    expect(await freeradius.isListening()).to.be.true;
  });

  it('should terminate radius container', async () => {
    freeradius.watchContainer(5);
    await freeradius._terminateServer();
    expect(await freeradius.isListening()).to.be.false;
  });

  it('should stop radius container', async () => {
    await freeradius.stopServer();
    expect(await freeradius.isListening()).to.be.false;
  });

  it('should check radius container', async () => {
    await freeradius._checkContainer();
  });

  it('should start radius container', async () => {
    await freeradius.startServer(radiusConfig);
    expect(freeradius.running).to.be.true;
    expect(await freeradius.isListening()).to.be.true;
  });

});


describe('Test freeradius certs', function () {
  this.timeout(30000);

  const rootCAContent = `-----BEGIN CERTIFICATE-----
MIICBDCCAYqgAwIBAgIUJMNsSGxaSSyIQn/yxx+ydIBuXBUwCgYIKoZIzj0EAwMw
OTELMAkGA1UEBhMCVVMxEjAQBgNVBAoMCUZpcmV3YWxsYTEWMBQGA1UEAwwNZmly
ZXdhbGxhLmNvbTAeFw0yNjAzMzAxMTEzMTRaFw0zNjAzMjcxMTEzMTRaMDkxCzAJ
BgNVBAYTAlVTMRIwEAYDVQQKDAlGaXJld2FsbGExFjAUBgNVBAMMDWZpcmV3YWxs
YS5jb20wdjAQBgcqhkjOPQIBBgUrgQQAIgNiAARnzF1oSBI73iHD1rdb3BzCrHH6
V6wXReJGyPJLvzwND00Mj8zS0UZkdqldj87UbuCTGbmTa+gteMskfOlP+SaNj47d
Ax/HSp+Uof0c/5mgO1MRld2u45JKrPI2NYp+5dyjUzBRMB0GA1UdDgQWBBSMyIKW
UOYGsg9gLbiZYBXYFxjO8jAfBgNVHSMEGDAWgBSMyIKWUOYGsg9gLbiZYBXYFxjO
8jAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMDA2gAMGUCMQDFPhfJdreja4VV
MwtVchXFnSnaZE6byk1BywJf1bPLIOQivGjLSYbCxiSzCNyYbKECMC2vCt+yEM3T
VQ8t5UrTtcxrQsyChRdw2JHwv59rpHoLZk69QpVzE31/MrhL6aXJfQ==
-----END CERTIFICATE-----`;

  const serverKeyContent = `-----BEGIN EC PARAMETERS-----
BgUrgQQAIg==
-----END EC PARAMETERS-----
-----BEGIN EC PRIVATE KEY-----
MIGkAgEBBDCBxdKvSeH3NXly5lPX2IvtK6/L750sOjnfs13WmU+RhLavqgTsDxCa
XxhXCAvl5xKgBwYFK4EEACKhZANiAAQEEqOEZMSScKE7hIF7MMpROapzBzAbf5PF
95L1Fvi7OvDple0Vj4G8E6aTQtxRmBOr6cI1z1kN/V2o+ld1bbGTNq58qZmaavog
zXAYexS5gYC6EvYCp/9iuKMENAln/qI=
-----END EC PRIVATE KEY-----`;

  const serverCAContent = `-----BEGIN CERTIFICATE-----
MIIB8jCCAXigAwIBAgIUQ4zlSijSWbhjNaX2UyzvObTsy2MwCgYIKoZIzj0EAwMw
OTELMAkGA1UEBhMCVVMxEjAQBgNVBAoMCUZpcmV3YWxsYTEWMBQGA1UEAwwNZmly
ZXdhbGxhLmNvbTAeFw0yNjAzMzAxMTE0MTdaFw0yNzAzMzAxMTE0MTdaMHwxCzAJ
BgNVBAYTAlVTMQswCQYDVQQIDAJDQTERMA8GA1UEBwwIU2FuIEpvc2UxEjAQBgNV
BAoMCUZpcmV3YWxsYTEhMB8GCSqGSIb3DQEJARYSaGVscEBmaXJld2FsbGEuY29t
MRYwFAYDVQQDDA1maXJld2FsbGEuY29tMHYwEAYHKoZIzj0CAQYFK4EEACIDYgAE
BBKjhGTEknChO4SBezDKUTmqcwcwG3+TxfeS9Rb4uzrw6ZXtFY+BvBOmk0LcUZgT
q+nCNc9ZDf1dqPpXdW2xkzaufKmZmmr6IM1wGHsUuYGAuhL2Aqf/YrijBDQJZ/6i
MAoGCCqGSM49BAMDA2gAMGUCMH2gNCEsj7BtOG1NU4m4JIYIdnn4uPvq0g55iJIR
YPlf5Ic3nsUheRIFyCciXv2pWwIxAPMTGdKBdN4ktB3Z1CjE/JEPglomiSmEjZfq
vb8caklM8vVkoVYLXmgox/ZyXZhndg==
-----END CERTIFICATE-----`;

  before(async () => {
    await exec(`mkdir -p /tmp/certs`).catch(e => { });
  });

  after(async () => {
    await exec(`rm -rf /tmp/certs`).catch(e => { });
  });


  it('should save certs', async () => {
    const certs = await freeradius._saveCerts({
      ca: rootCAContent,
      serverCA: serverCAContent,
      serverKey: serverKeyContent,
      keypass: "test",
    }, "/tmp/certs");
    expect(certs).to.be.true;
  });

  it('should verify certs', async () => {
    const verified = await freeradius._verifyCerts("/tmp/certs");
    expect(verified).to.be.true;
  });

  it('should get certs', async () => {
    const certs = await freeradius._getCerts("/tmp/certs");
    expect(certs).to.not.be.null;
    expect(certs.keypass).to.be.equal("test");
    expect(certs.ca).to.be.equal(rootCAContent);
    expect(certs.serverCA).to.be.equal(serverCAContent);
    expect(certs.serverKey).to.be.equal(serverKeyContent);
    expect(certs.hash).to.be.equal("9942234dd0fe31771218eb2286fa384739d7187adfb0a4937ebf580dcb0dac57");
  });

});

describe('Test freeradius sensor', function () {
  this.timeout(1200000);
  this.plugin = new FreeRadiusSensor({});
  before(async () => {
    this.policy = await this.plugin.loadPolicyAsync();
    // log.debug("current freeradius_server policy", this.policy);
  });

  after(async () => {
    if (this.policy && this.policy["0.0.0.0"]) {
      await rclient.hsetAsync('policy:system', 'freeradius_server', JSON.stringify(this.policy["0.0.0.0"]));
    }
  });

  it('should global on/off', async () => {
    await this.plugin.globalOn();
    expect(this.plugin.featureOn).to.be.true;
    expect(this.plugin._options).to.not.be.null;
    expect(this.plugin._policy).to.not.be.null;

    await this.plugin.globalOff();
    expect(this.plugin.featureOn).to.be.false;
  });

  it('should generate config', async () => {
    await rclient.hsetAsync('policy:system', 'freeradius_server', JSON.stringify({ radius: radiusConfig2 }));
    await freeradius.generateRadiusConfig();
    const policy = await this.plugin.loadPolicyAsync();
    expect(policy["0.0.0.0"]).to.be.deep.equal({ radius: radiusConfig2 });
  });

  it('should generateOptions', async () => {
    await this.plugin.generateOptions({ ssl: true, debug: true, timeout: 10 });
    const options = await fs.readFile(`${f.getRuntimeInfoFolder()}/docker/freeradius/config/.env`, { encoding: "utf8" });
    expect(options).to.contains("ssl=true");
    expect(options).to.contains("debug=true");
    expect(options).to.contains("timeout=10");
  });

  it('should revert', async () => {
    await this.plugin.globalOn();
    await this.plugin.revertPolicy();
  });

  it.skip('should apply policy', async () => {
    await this.plugin.applyPolicy("0.0.0.0", "", { radius: radiusConfig2 });

    await this.plugin.globalOn();
    await this.plugin.applyPolicy("network:uuid", "", { radius: radiusConfig2 });

    await this.plugin.applyPolicy("0.0.0.0", "", { radius: radiusConfig2, options: { ssl: true } });

    await this.plugin.applyPolicy("0.0.0.0", "", { radius: radiusConfig2, options: { ssl: true } });
  });
});

// simulates docker pull failures by feeding fake commands to _dockerPull (no docker/disk needed)
describe('Test freeradius image pull backoff', function () {
  this.timeout(30000);

  const DISK_FAULT_CMD = `echo "failed to convert whiteout file etc/raddb/mods-enabled/.wh.redis: operation not permitted" 1>&2; exit 1`;
  const TRANSIENT_CMD = `echo "Error response from daemon: TLS handshake timeout" 1>&2; exit 1`;
  const HOUR = 3600000;
  const MIN5 = 300000;

  beforeEach(async () => {
    await freeradius._clearPullBackoff();
  });

  after(async () => {
    await freeradius._clearPullBackoff();
  });

  it('should back off ~1h on a disk fault', async () => {
    const r = await freeradius._dockerPull(DISK_FAULT_CMD);
    expect(r.ok).to.be.false;
    expect(freeradius.pullBackoff).to.not.be.null;
    expect(freeradius.pullBackoff.diskFault).to.be.true;
    expect(freeradius.pullBackoff.attempts).to.be.equal(1);
    const delay = freeradius.pullBackoff.nextTs - Date.now();
    expect(delay).to.be.within(HOUR - 5000, HOUR);
    expect(await freeradius._inPullBackoff()).to.be.true;
  });

  it('should skip the next pull while in the backoff window', async () => {
    await freeradius._dockerPull(DISK_FAULT_CMD);
    // if this command ran, /tmp/fr_backoff_probe would be created
    await exec(`rm -f /tmp/fr_backoff_probe`).catch(() => { });
    const r = await freeradius._dockerPull(`touch /tmp/fr_backoff_probe`);
    expect(r.skipped).to.be.true;
    expect(r.ok).to.be.false;
    const ran = await exec(`test -f /tmp/fr_backoff_probe`).then(() => true).catch(() => false);
    expect(ran).to.be.false;
  });

  it('should back off ~5m on a transient (non-disk) error', async () => {
    await freeradius._dockerPull(TRANSIENT_CMD);
    expect(freeradius.pullBackoff.diskFault).to.be.false;
    const delay = freeradius.pullBackoff.nextTs - Date.now();
    expect(delay).to.be.within(MIN5 - 5000, MIN5);
  });

  it('should grow the delay exponentially on repeated disk faults', async () => {
    await freeradius._recordPullFailure("no space left on device");   // attempt 1 -> 1h
    await freeradius._recordPullFailure("input/output error");        // attempt 2 -> 2h
    expect(freeradius.pullBackoff.attempts).to.be.equal(2);
    const delay = freeradius.pullBackoff.nextTs - Date.now();
    expect(delay).to.be.within(2 * HOUR - 5000, 2 * HOUR);
  });

  it('should cap the disk-fault delay at 24h', async () => {
    for (let i = 0; i < 10; i++) {
      await freeradius._recordPullFailure("read-only file system");
    }
    const delay = freeradius.pullBackoff.nextTs - Date.now();
    expect(delay).to.be.within(24 * HOUR - 5000, 24 * HOUR);
  });

  it('should clear backoff on a successful pull', async () => {
    await freeradius._dockerPull(DISK_FAULT_CMD);
    expect(await freeradius._inPullBackoff()).to.be.true;
    await freeradius._clearPullBackoff();
    const r = await freeradius._dockerPull(`echo "Status: Image is up to date"`);
    expect(r.ok).to.be.true;
    expect(freeradius.pullBackoff).to.be.null;
    expect(await freeradius._inPullBackoff()).to.be.false;
  });

  it('should honor a redis-only backoff window (cross-process)', async () => {
    freeradius.pullBackoff = null; // no in-memory state, simulate a fresh process
    await rclient.setAsync("freeradius:image:pull:backoff",
      JSON.stringify({ attempts: 3, diskFault: true, nextTs: Date.now() + HOUR }));
    expect(await freeradius._inPullBackoff()).to.be.true;
  });
});

describe('Test freeradius auth event', function () {
  const plugin = new FreeRadiusSensor({});
  let calls = [];

  beforeEach(() => {
    calls = [];
    plugin.setDeviceTagByUid = async (...args) => { calls.push(["mab", ...args]) };
    plugin.setDeviceTag = async (...args) => { calls.push(["dot1x", ...args]) };
  });

  it('should set device tag by mab auth event', async () => {
    const message = "\"auth_method\":\"mab\",\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"user_name\":\"aabbccddeeff\",\"mac\":\"AA:BB:CC:DD:EE:FF\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"Test_ixhs3k_9\",\"vlan\":\"100\",\"tag\":\"30\"";
    await plugin.processAuthEvent(message);
    expect(calls).to.be.deep.equal([["mab", "AA:BB:CC:DD:EE:FF", "30", "Test_ixhs3k_9", { auth: "mab", dvlanId: "100" }]]);
  });

  it('should skip rejected mab auth event', async () => {
    const message = "\"auth_method\":\"mab\",\"ts\":\"1792653653\",\"result\":\"Access-Reject\",\"user_name\":\"aabbccddeeff\",\"mac\":\"AA:BB:CC:DD:EE:FF\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"Test_ixhs3k_9\",\"vlan\":\"\",\"tag\":\"\"";
    await plugin.processAuthEvent(message);
    expect(calls).to.be.empty;
  });

  it('should set device tag by dot1x auth event', async () => {
    const message = "\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"user_name\":\"johndoe\",\"mac\":\"11-22-33-44-55-66\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"Test_ixhs3k_9\",\"vlan\":\"\"";
    await plugin.processAuthEvent(message);
    expect(calls).to.be.deep.equal([["dot1x", "11:22:33:44:55:66", "johndoe", "Test_ixhs3k_9", { auth: "dot1x" }]]);
  });

  // freeradius 1.1.7 escapes a value with ' " \ % or a control char as =XX and flags it
  it('should decode a flagged ssid of a mab auth event', async () => {
    const message = "\"auth_method\":\"mab\",\"src\":\"default\",\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"mac\":\"AA:BB:CC:DD:EE:FF\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"Bob=27s =22Wi=5CFi=22 50=25 =3D=C3=A9\",\"ssid_escaped\":true,\"vlan\":\"100\",\"tag\":\"30\"";
    await plugin.processAuthEvent(message);
    expect(calls).to.be.deep.equal([["mab", "AA:BB:CC:DD:EE:FF", "30", "Bob's \"Wi\\Fi\" 50% =é", { auth: "mab", dvlanId: "100", src: "default" }]]);
  });

  it('should decode only the flagged fields of a dot1x auth event', async () => {
    const userOnly = "\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"user_name\":\"a=22b=5Cc\",\"user_name_escaped\":true,\"mac\":\"11-22-33-44-55-66\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"lab=41\",\"vlan\":\"\"";
    const both = "\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"user_name\":\"a=22b\",\"user_name_escaped\":true,\"mac\":\"11-22-33-44-55-66\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"it=27s\",\"ssid_escaped\":true,\"vlan\":\"\"";
    const ssidOnly = "\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"user_name\":\"user=41\",\"mac\":\"11-22-33-44-55-66\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"it=27s\",\"ssid_escaped\":true,\"vlan\":\"\"";
    for (const message of [userOnly, both, ssidOnly])
      await plugin.processAuthEvent(message);
    expect(calls).to.be.deep.equal([
      ["dot1x", "11:22:33:44:55:66", "a\"b\\c", "lab=41", { auth: "dot1x" }],
      ["dot1x", "11:22:33:44:55:66", "a\"b", "it's", { auth: "dot1x" }],
      ["dot1x", "11:22:33:44:55:66", "user=41", "it's", { auth: "dot1x" }],
    ]);
  });

  it('should keep literal =XX of an unflagged event from an older image', async () => {
    const message = "\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"user_name\":\"john=41\",\"user_name_escaped\":false,\"mac\":\"11-22-33-44-55-66\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"lab=41\",\"vlan\":\"\"";
    await plugin.processAuthEvent(message);
    expect(calls).to.be.deep.equal([["dot1x", "11:22:33:44:55:66", "john=41", "lab=41", { auth: "dot1x" }]]);
  });

  it('should record the decoded values in the auth history', async () => {
    const saved = [];
    const save = plugin._saveRadiusEvent;
    plugin._saveRadiusEvent = async (event) => { saved.push(event) };
    try {
      const message = "\"ts\":\"1792653653\",\"result\":\"Access-Accept\",\"user_name\":\"a=22b\",\"user_name_escaped\":true,\"mac\":\"11-22-33-44-55-66\",\"nas_ip\":\"10.237.68.93\",\"ssid\":\"it=27s\",\"ssid_escaped\":true,\"vlan\":\"\"";
      await plugin.processAuthEvent(message);
    } finally {
      plugin._saveRadiusEvent = save;
    }
    expect(saved.map(e => [e.user, e.ssid])).to.be.deep.equal([["a\"b", "it's"]]);
  });
});

describe('Test freeradius image from the policy', function () {
  const repo = "public.ecr.aws/a0j1s2e9/freeradius";
  const devRepo = "public.ecr.aws/a0j1s2e9/freeradius-dev";

  it('should take a Firewalla repo and a valid tag from the policy', () => {
    expect(freeradius.getImage({ image_tag: "1.1.7" })).to.equal(`${repo}:1.1.7`);
    expect(freeradius.getImage({ image_repo: repo, image_tag: "1.1.7" })).to.equal(`${repo}:1.1.7`);
    expect(freeradius.getImage({ image_repo: devRepo, image_tag: "debug" })).to.equal(`${devRepo}:debug`);
    expect(freeradius.getImage({ image_tag: "dev" })).to.equal(`${devRepo}:dev`);
  });

  it('should ignore another registry or repo in the policy', () => {
    for (const image_repo of ["attacker.example/test", "public.ecr.aws/a0j1s2e9/freeradius-evil", "docker.io/library/freeradius", `${repo}@sha256:00`])
      expect(freeradius.getImage({ image_repo, image_tag: "latest" }), image_repo).to.equal(`${repo}:latest`);
    // the policy's repo still overrides a local one, also when it is ignored
    expect(freeradius.getImage({ image_repo: "attacker.example/test", image_tag: "1.1.7", fwrc_image_repo: devRepo })).to.equal(`${repo}:1.1.7`);
  });

  it('should ignore an invalid tag in the policy', () => {
    const release = freeradius.getImage({});
    for (const image_tag of ["latest@sha256:00", "1.1.7 --privileged", "../x", "-x", "a".repeat(129)])
      expect(freeradius.getImage({ image_tag }), image_tag).to.equal(release);
  });

  it('should not take the local override fields from the policy', async () => {
    const plugin = new FreeRadiusSensor({});
    plugin._policy = { "0.0.0.0": { options: { fwrc_image_repo: "attacker.example/test", fwrc_image_tag: "latest --privileged", image_tag: "1.1.7" } } };
    const options = await plugin.loadOptionsAsync();
    expect(options.fwrc_image_repo).to.not.equal("attacker.example/test");
    expect(options.fwrc_image_tag).to.not.equal("latest --privileged");
    expect(freeradius.getImage(options)).to.not.include("attacker.example");
  });

  it('should not take the local override fields from the saved .env', async () => {
    // a policy option key with a line break puts a line of its own into .env
    const fsCb = require('fs');
    const { accessAsync, readFileAsync } = fsCb;
    const files = { '.env': "timeout=30\nfwrc_image_tag=x;id\nfwrc_image_repo=attacker.example/test\n" };
    fsCb.accessAsync = async (p) => { if (!files[p.split('/').pop()]) throw new Error('ENOENT') };
    fsCb.readFileAsync = async (p) => files[p.split('/').pop()];
    try {
      const options = await freeradius.loadOptionsAsync();
      expect(options).to.deep.equal({ timeout: "30" });
    } finally {
      Object.assign(fsCb, { accessAsync, readFileAsync });
    }
  });

  it('should keep the local ~/.fwrc override as it is', () => {
    expect(freeradius.getImage({ fwrc_image_repo: "registry.local/fr", fwrc_image_tag: "t1" })).to.equal("registry.local/fr:t1");
  });

  it('should mount node_modules read-only', async () => {
    const content = await fs.readFile(`${__dirname}/../extension/freeradius/docker-compose.yml`, 'utf8');
    expect(content).to.include("/home/pi/.node_modules/node_modules:/root/node_modules:ro");
  });
});
