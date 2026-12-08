/*    Copyright 2016-2020 Firewalla Inc.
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
let instance = null;

// openssl verify errors (X509_verify_cert_error_string) as stable values for the app
const CERT_ERRORS = {
  "unable to get issuer certificate": "cert_invalid_issuer",
  "unable to get local issuer certificate": "cert_invalid_issuer",
  "unable to verify the first certificate": "cert_invalid_issuer",
  "self signed certificate in certificate chain": "cert_invalid_issuer",
  "certificate has expired": "cert_expired",
  "certificate is not yet valid": "cert_not_yet_valid",
};

const sysManager = require('../../net2/SysManager.js')
const fc = require('../../net2/config.js')
const conntrack = require('../../net2/Conntrack.js')
const Constants = require('../../net2/Constants.js')
const IntelTool = require('../../net2/IntelTool.js')
const intelTool = new IntelTool()
const _ = require('lodash')
const validator = require('validator')

const HostTool = require('../../net2/HostTool.js');
const hostTool = new HostTool();

const log = require('../../net2/logger.js')(__filename);

// issuers whose chains fail validation for known benign reasons, used until the cloud hashset gives a list
const DEFAULT_IGNORED_ISSUERS = [
  "CN=Microsoft ECC Product Root Certificate Authority 2018,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US",
  "CN=Microsoft Root Certificate Authority 2011,O=Microsoft Corporation,L=Redmond,ST=Washington,C=US",
];

// DNs matched attribute by attribute, so their order doesn't matter
class IssuerList {
  constructor(defaults) {
    this.defaults = defaults;
    this.set(null);
  }

  // an array of DN strings from the cloud replaces the defaults
  set(dns) {
    if (!Array.isArray(dns) || !dns.length) dns = this.defaults;
    this.dns = dns.filter(_.isString).map(dn => intelTool.parseDN(dn));
  }

  has(issuer) {
    return this.dns.some(dn => _.isEqual(dn, issuer));
  }
}

class BroNotice {
  constructor() {
    if (instance === null) {
      instance = this;
      this.ignoredIssuers = new IssuerList(DEFAULT_IGNORED_ISSUERS);
      // an invalid issuer alarm is raised only for these issuers; a config layer over config.json may drop or retype it
      const blacklist = fc.getConfig().invalidCertIssuerBlacklist;
      this.issuerBlacklist = new IssuerList(Array.isArray(blacklist) ? blacklist : []);
    }
  }

  startIssuerListLoaders() {
    return Promise.all([
      this._startIssuerListLoader(this.ignoredIssuers, {
        cacheKey: Constants.REDIS_KEY_INVALID_CERT_IGNORED_ISSUERS_CLOUD_CONFIG,
        hashsetName: Constants.KEY_INVALID_CERT_IGNORED_ISSUERS,
        label: 'invalid cert ignored issuers',
        acceptEmpty: true, // an emptied cloud list brings the defaults back
      }),
      this._startIssuerListLoader(this.issuerBlacklist, {
        cacheKey: Constants.REDIS_KEY_INVALID_CERT_ISSUER_BLACKLIST_CLOUD_CONFIG,
        hashsetName: Constants.KEY_INVALID_CERT_ISSUER_BLACKLIST,
        label: 'invalid cert issuer blacklist',
        acceptEmpty: false, // an empty cloud list is ignored, so the cached or config.json list stays
      }),
    ]);
  }

  // FireMain only; required here, it opens a redis subscription when loaded
  _startIssuerListLoader(list, { cacheKey, hashsetName, label, acceptEmpty }) {
    const CloudConfigLoader = require('../../sensor/CloudConfigLoader.js');
    const loader = new CloudConfigLoader({
      cacheKey, hashsetName, label, acceptEmpty,
      apply: dns => list.set(dns),
    });
    return loader.start();
  }

  // zeek's src is the client; sets p.local_is_client and returns whether the alarm device is it
  localIsClient(alarm, broObj) {
    const isClient = alarm["p.device.ip"] == broObj.src;
    alarm["p.local_is_client"] = isClient ? "1" : "0";
    return isClient;
  }

  //  src: guesser
  //  sub: target
  //  dst: no presence
  async processSSHScan(alarm, broObj) {
    const subMessage = broObj.sub
    // sub message:
    //   Sampled servers:  10.0.1.182, 10.0.1.182, 10.0.1.182, 10.0.1.182, 10.0.1.182

    let addresses = subMessage.replace(/.*Sampled servers: {2}/, '').split(", ")
    addresses = addresses.filter((v, i, array) => {
      return array.indexOf(v) === i
    })

    if (addresses.length == 0) {
      alarm["p.local.decision"] = "ignore";
      return null;
    }
    let deivceNames = [];
    for (const address of addresses) {
      let deviceName = await hostTool.getName(address);
      deviceName = deviceName ? deviceName : address;
      deivceNames.push(deviceName)
    }

    let target = addresses[0];

    if (this.localIsClient(alarm, broObj)) {
      // attacker is internal device
      alarm["p.dest.ip"] = target;
    } else {
      // attacker is external device
      alarm["p.device.ip"] = target;
      alarm["device"] = target;
    }

    alarm["p.message"] = `${alarm["p.message"].replace(/\.$/, '')} on device: ${deivceNames.join(",")}`
  }

  //  src: scanner
  //  dst: target
  //  sub: "local" || "remote"
  async processPortScan(alarm, broObj) {
    this.localIsClient(alarm, broObj);
    // a local device fanning out to an internet host is mostly a proxy, VPN or P2P client, not a scan
    if (alarm["p.local_is_client"] == "1" && !sysManager.isLocalIP(alarm["p.dest.ip"])
      && !await hostTool.getMacEntryByIPRecord(alarm["p.dest.ip"])) {
      log.verbose("Ignoring outbound port scan notice", broObj);
      return false;
    }
    // zeek's src is always the scanner, but BroDetect files the alarm under the target
    // when src is not a local device, so the scanner is p.dest.ip in that case
    const scanner = alarm["p.local_is_client"] == "1" ? alarm["p.device.ip"] : alarm["p.dest.ip"];
    const target = alarm["p.local_is_client"] == "1" ? alarm["p.dest.ip"] : alarm["p.device.ip"];
    let srcName = null;
    let dstName = null;
    if (sysManager.isLocalIP(scanner)) {
      srcName = await hostTool.getName(scanner);
    }
    if (sysManager.isLocalIP(target)) {
      dstName = await hostTool.getName(target);
    }
    alarm['p.message'] = `${srcName ? srcName : scanner} was scanning ports of ${dstName ? dstName + `(${target})`: target}.`;
    return true;
  }

  async processHeartbleed(alarm, broObj) {
    if (!this.localIsClient(alarm, broObj)) {
      // initiated from outside
      alarm["p.action.block"] = true; // block automatically if initiated from outside in
    }

    if (alarm['p.noticeType'] == 'Heartbleed::SSL_Heartbeat_Attack_Success')
      alarm['p.action.block'] = true; // block automatically if attack succeed
  }

  //  sub: interesting host name
  async processSSHInterestingLogin(alarm, broObj) {
    const sub = broObj["sub"];

    if (sub) {
      alarm["p.dest.name"] = sub;
    }
  }

  // on HTTP src/dst compiles with HTTP connection
  // sub: match description link
  async processTeamCymru(alarm, broObj) {
    if (!this.localIsClient(alarm, broObj)) {
      // initiated from outside
      alarm["p.action.block"] = true; // block automatically if initiated from outside in
    }

    if (broObj["file_mime_type"]) {
      alarm["p.file.type"] = broObj["file_mime_type"];
    }

    if (broObj["file_desc"]) {
      alarm["p.file.desc"] = broObj["file_desc"];
    }

    if (broObj.sub) {
      alarm["p.malware.reference"] = broObj.sub;
    }
  }

  //  src: tls client
  //  dst: tls server
  async processInvalidServerCert(alarm, broObj) {
    if (!fc.isFeatureOn("cyber_security.invalidServerCert")) return false;
    // local servers are dropped: self-signed NAS, printer and router UIs would only be noise
    if (!this.localIsClient(alarm, broObj) || sysManager.isLocalIP(broObj.dst)) {
      log.verbose("Ignoring invalid server cert notice", broObj);
      return false;
    }
    // zeek's msg is "SSL certificate validation failed with (<openssl error>)", newer openssl spells "self-signed"
    const status = ((/\((.*)\)$/.exec(broObj.msg) || [])[1] || "").replace("self-signed", "self signed");
    if (status == "self signed certificate") {
      log.verbose("Ignoring self-signed server cert notice", broObj);
      return false;
    }
    alarm["p.dest.ssl.validation_status"] = CERT_ERRORS[status] || "cert_invalid";
    if (!fc.isFeatureOn(`cyber_security.invalidServerCert.${alarm["p.dest.ssl.validation_status"]}`)) {
      log.verbose("Ignoring invalid server cert notice of a disabled validation status", alarm["p.dest.ssl.validation_status"]);
      return false;
    }
    // the server's port, the orig side being the local client
    if (broObj["id.resp_p"]) alarm["p.dest.port"] = broObj["id.resp_p"];
    // a CN that is no domain, e.g. "Mijia Cloud", is a private CA's device cert, never meant for public CA validation
    // zeek's sub is the subject of the site's own cert
    const subject = intelTool.parseDN(broObj.sub || "");
    const cns = [].concat(subject.CN || []);
    if (cns.length && !cns.some(cn => validator.isFQDN(cn.startsWith("*.") ? cn.slice(2) : cn, { allow_underscores: true }))) {
      log.verbose("Ignoring invalid server cert notice of a non-domain CN", broObj.sub);
      return false;
    }
    if (!_.isEmpty(subject)) alarm["p.dest.ssl.subject"] = subject;
    // the conn entry of the failed handshake: the failure saveCertValidationFailure saved, read before an alarm exists
    // so known false positives are dropped, and the SNI cached at ClientHello, which DestInfoIntel keeps as the dest name
    let issuer = null;
    try {
      const conn = await conntrack.getConnEntries(broObj["id.orig_h"], broObj["id.orig_p"], broObj["id.resp_h"], broObj["id.resp_p"], "tcp") || {};
      issuer = conn.validation_failed_issuer ? JSON.parse(conn.validation_failed_issuer) : null;
      if (issuer && this.ignoredIssuers.has(issuer)) {
        log.verbose("Ignoring invalid server cert notice of an ignored issuer", issuer);
        return false;
      }
      if (issuer) alarm["p.dest.ssl.validation_failed_cert"] = { issuer };
      // flat strings, so an exception (mute) can match them: the full DN identifies the CA even without a CN,
      // the name is for display
      if (conn.validation_failed_issuer_dn) alarm["p.dest.ssl.validation_failed_cert_issuer"] = conn.validation_failed_issuer_dn;
      const issuerName = issuer && ["CN", "O", "OU"].map(a => [].concat(issuer[a] || [])[0]).find(Boolean);
      if (issuerName) alarm["p.dest.ssl.validation_failed_cert_issuer_name"] = issuerName;
      if (conn.validation_failed_fp) alarm["p.dest.ssl.validation_failed_fp"] = conn.validation_failed_fp;
      if (conn.validation_status) alarm["e.dest.ssl.validation_status"] = conn.validation_status;
      if (conn.cert_chain) alarm["e.dest.ssl.cert_chain"] = conn.cert_chain;
      const host = conn[Constants.REDIS_HKEY_CONN_HOST];
      if (host) alarm["p.dest.name"] = host;
    } catch (err) {
      log.warn("Failed to look up the connection of invalid server cert notice", err.message);
    }
    // without the issuer DN there is nothing to match against the blacklist, so the alarm is dropped too;
    // always so where zeek doesn't load ssl-cert-chain.zeek (blue, red, navy, ubt)
    if (alarm["p.dest.ssl.validation_status"] == "cert_invalid_issuer" && !(issuer && this.issuerBlacklist.has(issuer))) {
      log.verbose("Ignoring invalid server cert notice of an issuer not on the blacklist", issuer);
      return false;
    }
    return true;
  }

  //  src: victim
  //  dst: no presence
  // not localIsClient: here zeek's src is the attacked server, so the direction is inverse
  async processSQLInjection(alarm, broObj) {
    if (alarm["p.device.ip"] == broObj.src) {
      alarm["p.local_is_client"] = "0";
      alarm["p.action.block"] = true;
    } else {
      alarm["p.local_is_client"] = "1";
    }
  }

  async processNotice(alarm, broObj) {
    const noticeType = alarm["p.noticeType"];

    if (!noticeType || !broObj) {
      log.warn('Invalid bro notice', broObj)
      return null;
    }

    // ignore notice triggered by Firewalla itself
    if (sysManager.isMyIP(broObj.src) || sysManager.isMyIP6(broObj.src)) {
      log.info("Ignoring bro notice", broObj)
      return null;
    }

    alarm["e.bro.raw"] = JSON.stringify(broObj);

    switch (noticeType) {
      case "SSH::Password_Guessing":
        await this.processSSHScan(alarm, broObj);
        break;

      case "Heartbleed::SSL_Heartbeat_Attack":
      case "Heartbleed::SSL_Heartbeat_Attack_Success":
        await this.processHeartbleed(alarm, broObj);
        break;

      case "Scan::Port_Scan":
        if (!await this.processPortScan(alarm, broObj)) return null;
        break;

      case "SSH::Interesting_Hostname_Login":
        await this.processSSHInterestingLogin(alarm, broObj);
        break;

      case "TeamCymruMalwareHashRegistry::Match":
        await this.processTeamCymru(alarm, broObj);
        break;

      case 'HTTP::SQL_Injection_Victim':
        await this.processSQLInjection(alarm, broObj);
        break

      case "SSL::Invalid_Server_Cert":
        if (!await this.processInvalidServerCert(alarm, broObj)) return null;
        break;

      case 'Signatures::Sensitive_Signature':
        // should dealing with signature event here?
      default:
        // do nothing
        log.verbose(`Unsupported zeek notice type ${noticeType}, ignored`, noticeType);
        log.verbose(broObj)
        return null;
    }
    return alarm;
  }

  getBlockTarget(alarm) {
    return {
      type: "ip",
      target: alarm["p.dest.ip"]
    }
  }
}

module.exports = new BroNotice();
