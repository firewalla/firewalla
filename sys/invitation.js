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

const log = require('../net2/logger.js')(__filename);

const uuid = require("uuid");


const { delay, addMaskedIds, maskId } = require('../util/util.js');
const network = require('network');
const qrcode = require('qrcode-terminal');

const bone = require("../lib/Bone.js");

const exec = require('child-process-promise').exec;

const networkTool = require('../net2/NetworkTool')();

const license = require('../util/license.js');

const rclient = require('../util/redis_manager.js').getRedisClient()

const platformLoader = require('../platform/PlatformLoader.js');
const platform = platformLoader.getPlatform();

const iptool = require('ip');

const clientMgmt = require('../mgmt/ClientMgmt.js');

const config = require('../net2/config.js').getConfig();

const sysManager = require('../net2/SysManager.js');
const pairedAppEventTool = require('../net2/PairedAppEventTool.js');
const Constants = require('../net2/Constants.js');

const FW_SERVICE = "Firewalla";
const FW_SERVICE_TYPE = "fb";
const FW_ENDPOINT_NAME = "netbot";

const defaultCheckInterval = 3; // 3 seconds
const defaultTotalTimeout = 60*60;

class FWInvitation {

  constructor(cloud, gid, symmetrickey) {
    this.cloud = cloud;
    this.gid = gid
    this.symmetrickey = symmetrickey
    this.totalTimeout = defaultTotalTimeout;
    this.checkInterval = defaultCheckInterval;
    this.recordFirstBinding = true

    // in noLicenseMode, a default password will be used, a flag 'firstTime' needs to be used to tell app side to use default password
    if(symmetrickey.noLicenseMode) {
      this.firstTime = true;
    } else {
      this.firstTime = false;
    }
  }

  displayKey(key) {
    log.info("\n\n-------------------------------\n");
    log.info("If asked by APP type in this key: ", key);
    log.info("\n-------------------------------");
    log.info("\n\nOr Scan this");
    log.info("\n");

    qrcode.generate(key);
  }

  /*
   * This will enable user to scan the QR code
   * bypass the proximity encryption used
   *
   * please keep this disabled for production
   */

  displayInvite(obj) {
    log.info("\n\n-------------------------------\n");
    log.info("Please scan this to get the invite directly.\n\n");
    log.info("\n\n-------------------------------\n");
    let str = JSON.stringify(obj);
    qrcode.generate(str);
  }

  displayLicense(license) {
    if(!license)
      return

    log.info("\n\n-------------------------------\n");
    log.info("\n\nLicense QR");
    log.info("\n");
    qrcode.generate(license)
  }

  displayBonjourMessage(msg) {
    if(!msg)
      return

    log.info("\n\n-------------------------------\n");
    log.info("\n\nBonjour Message QR");
    log.info("\n");
    const copy = JSON.parse(JSON.stringify(msg));
    copy.type = "pairing";
    qrcode.generate(JSON.stringify(copy))
  }

  async storeBonjourMessage(msg) {
    const key = "firekick:pairing:message";
    await rclient.setAsync(key, JSON.stringify(msg));
    await rclient.expireAsync(key, this.totalTimeout);
  }

  async unsetBonjourMessage() {
    const key = "firekick:pairing:message";
    return rclient.delAsync(key);
  }

  async checkLocalInvitation() {
    const key = "firekick:local:payload";
    const payload = await rclient.getAsync(key);
    if(!payload) {
      return null;
    }

    try {
      const invite = JSON.parse(payload);
      if(invite.ts) {
        const procStartTime = Math.floor(new Date() / 1000) - process.uptime();
        if (Number(invite.ts) >= procStartTime) {
          // Only process local payload if the generation time of the payload is older than firekick process
          // this is to ensure the existing running firekick won't process the payload
          // app may restart firekick in the future to pick up this payload record
          log.warn("firekick local payload timestamp is newer than pairing process, ignore.", Number(invite.ts));
          return null;
        }
      }

      log.forceInfo("Processing local payload with payload timestamp:", invite.ts);
      // when flag is set, should clean after processing
      await rclient.setAsync("firereset:local:payload:flag", 1, "EX", 7200);

      if(invite.eid && invite.license) {
        const isValid = await this.isLocalLicenseValid(invite.license);

        if(!isValid) {
          log.info("License is not valid, ignore");
          await rclient.setAsync("firereset:error", "invalid_license");
          return null;
        }

        log.info("Going to pair through local:", maskId(invite.eid));
        return {
          value: invite.eid,
          evalue: JSON.stringify({
            license: invite.license
          })
        };
      } else {
        return null;
      }
    } catch(err) {
      log.forceInfo("Invalid local payload")
      await rclient.setAsync("firereset:error", "invalid_license");
      await rclient.delAsync(key); // this should always be used only once
      return null
    }
  }

  // check if the temperary license is valid
  async isLocalLicenseValid(targetLicense) {
    const licenseJSON = await license.getLicenseAsync();
    const tempLicense = await rclient.getAsync("firereset:license");
    const licenseString = licenseJSON && licenseJSON.DATA && licenseJSON.DATA.UUID;

    if(!tempLicense || !targetLicense) {
      log.forceInfo("License info not exist");
      return false;
    }

    if(tempLicense !== targetLicense) {
      log.forceInfo("Unmatched License:", maskId(tempLicense), maskId(targetLicense));
      return false;
    }

    if(!licenseString) {
      return true;
    }

    if(licenseString !== targetLicense) {
      log.forceInfo("Unmatched License 2:", maskId(licenseString), maskId(targetLicense));
      return false;
    }

    return true;
  }

  // check if the temperary license information in redis should be cleaned
  async cleanupTempLicenseInfo() {
    const licenseJSON = await license.getLicenseAsync();
    const tempLicense = await rclient.getAsync("firereset:license");
    const licenseString = licenseJSON && licenseJSON.DATA && licenseJSON.DATA.UUID;

    if(!tempLicense) {
      log.info("No need to remove if not existing")
      return;
    }

    if(!licenseString) { // always remove if no license has been fully registered in firekick
      log.forceInfo("Cleaning temp license cache");
      await rclient.delAsync("firereset:license");
      return;
    }

    if(licenseString !== tempLicense) {
      log.forceInfo("Cleaning unmatched temp license cache");
      await rclient.delAsync("firereset:license"); // remove if they are different
    }

  }

  /*
   * Resolve the paired app info, same fields HostManager.encipherMembersForInit builds for the app:
   * - name  : account of the paired app, from sys:ept:memberEmails, or sys:ept:members which is
   *           refreshed from cloud group info by EptCloudExtension.recordAllRegisteredClients
   * - dName : device name, from sys:ept:memberNames, written by netbot from appInfo
   * Local redis only covers eids already in the group before this pairing, so fall back to reloading
   * the group from cloud to at least resolve the account of a brand new eid.
   * Fields that cannot be resolved are left out, pairing should never fail because of this.
   */
  async getPairedMemberInfo(eid) {
    let name = null;
    let dName = null;
    try {
      name = await rclient.hgetAsync(Constants.REDIS_KEY_EPT_MEMBER_EMAILS, eid);

      if (!name) {
        const members = await rclient.smembersAsync("sys:ept:members") || [];
        for (const member of members) {
          const m = JSON.parse(member);
          if (m && m.eid === eid && m.name) {
            name = m.name;
            break;
          }
        }
      }

      dName = await rclient.hgetAsync("sys:ept:memberNames", eid);
    } catch (err) {
      log.error(`Failed to get member info of ${maskId(eid)} from redis:`, err.message);
    }

    if (!name) {
      try {
        const group = await this.cloud.groupFind(this.gid);
        const skeys = group && group.group && group.group.symmetricKeys;
        const skey = Array.isArray(skeys) && skeys.find(k => k.eid === eid);
        name = skey && skey.displayName;
      } catch (err) {
        log.error(`Failed to get member info of ${maskId(eid)} from cloud:`, err.message);
      }
    }

    const info = {};
    if (name) info.name = name;
    if (dName) info.dName = dName;
    return info;
  }

  async checkInvitation(rid) {
    log.forceInfo(`${this.leftCheckCount} Inviting ${rid} to group ${this.gid}`);
    try {
      this.leftCheckCount--;
      let rinfo = await this.checkLocalInvitation();
      if(rinfo === null) {
        rinfo = await this.cloud.eptinviteGroupByRid(this.gid, rid);
      }
      if(!rinfo || !rinfo.value) {
        throw new Error("Invalid rinfo");
      }

      if(!rinfo.evalue) {
        // FIXME: might enforce license in the future
        log.error("License info is not provided by App, maybe app version is too old");
      }

      let eid = rinfo.value;
      addMaskedIds(eid);
      let userInfoString = rinfo.evalue;
      let userInfo = null

      if(userInfoString) {
        try {
          userInfo = JSON.parse(userInfoString);
        } catch(err) {
          log.error("Failed to parse userInfo from app side");
        }
      }
      addMaskedIds(userInfo && userInfo.license);

      if (userInfo && userInfo.license) {
        // validate license first
        await bone.waitUntilCloudReadyAsync();
        const mac = await networkTool.getIdentifierMAC();
        if (!mac)
          return {
            status: "pending"
          };
        try {
          let lic = await bone.getLicenseAsync(userInfo.license, mac);
          if (lic) {
            const types = platform.getLicenseTypes();
            if (types && lic.DATA && lic.DATA.LICENSE &&
              lic.DATA.LICENSE.constructor.name === 'String' &&
              !types.includes(lic.DATA.LICENSE.toLowerCase())) {
              // invalid license
              log.error(`Unmatched license! Model is ${platform.getName()}, license type is ${lic.DATA.LICENSE}`);

              await this.cleanupTempLicenseInfo();

              // record license error
              await rclient.setAsync("firereset:error", "invalid_license_type");

              return {
                status: "pending"
              };
            } else {
              log.forceInfo("Got a new license");
              log.info("Got a new license:", lic && lic.DATA && maskId(lic.DATA.UUID));
              await license.writeLicense(lic);
            }
          }
        } catch (err) {
          log.error("Invalid license", String(err && err.message).split(userInfo.license).join(maskId(userInfo.license)));

          await this.cleanupTempLicenseInfo();

          // record license error
          await rclient.setAsync("firereset:error", "invalid_license");
          // all kinds of errors, unreachable server, license activation limit reached, should not retry infinitely
          if (this.leftCheckCount <= 0) {
            log.info("Invitation is expired! No App Linked");
            return {
              status: "expired",
            };
          } else {
            return {
              status: "pending"
            };
          }
        }

      }

      let inviteResult = await this.cloud.eptInviteGroup(this.gid, eid);

      // Record first binding time
      if(this.recordFirstBinding) {
        await rclient.setAsync('firstBinding', "" + (new Date() / 1000))
      }

      // admin or user
      if(this.recordFirstBinding) {
        await clientMgmt.registerAdmin({eid});
      } else {
        await clientMgmt.registerUser({eid});
      }
      // remove from revoked eid set
      await rclient.sremAsync(Constants.REDIS_KEY_EID_REVOKE_SET, eid);

      // dName of a brand new app is not available at this moment, it only comes with the appInfo of
      // the first init request. Leave a pending record here and let FireApi fire the phone_paired
      // event once dName is known, or once the pending record expires. FireMain may not even be
      // running yet on the very first pairing, an event fired here would simply be lost.
      const memberInfo = await this.getPairedMemberInfo(eid);
      await pairedAppEventTool.addPending(eid, Object.assign(memberInfo, {"ts": Date.now()}));

      log.forceInfo(`Linked App ${maskId(eid)} to this device successfully`);

      return {
        status: "success",
        payload: inviteResult
      };

    } catch(err) {
      if(err.statusCode != "404") {
        log.error(err);
      }

      if (this.leftCheckCount <= 0) {
        log.info("Invitation is expired! No App Linked");
        return {
          status: "expired",
        };
      } else {
        return {
          status: "pending"
        };
      }
    }
  }

  async broadcast() {
    this.checkCount = this.totalTimeout / this.checkInterval;
    log.info(`Check Interval: ${this.checkInterval}`);
    log.info(`Check Count: ${this.checkCount}`);

    this.leftCheckCount = this.checkCount;

    let obj = this.cloud.eptGenerateInvite();
    // the invite id is the pairing secret: mask it in every log line of this process, request uris included
    addMaskedIds(obj.r);

    let txtfield = {
      'gid': this.gid,
      'seed': this.symmetrickey.seed,
      'keyhint': '',
      'service': FW_SERVICE,
      'type': FW_SERVICE_TYPE,
      'mid': uuid.v4(),
      'exp': Date.now() / 1000 + this.totalTimeout,
      'licensemode': '1',
      version: config.version
    };

    if(this.diag) {
      this.diag.broadcastInfo = txtfield
    }

    const myIp = sysManager.myIp();
    const icOptions = {};
    if(myIp) {
      icOptions.interface = myIp;
    }

      txtfield.verifymode = "qr";
  
      if(this.firstTime) {
        txtfield.firsttime = '1'
      }
  
      txtfield.ek = this.cloud.encrypt(obj.r, this.symmetrickey.key);
  
      txtfield.model = platform.getName();
  
  //    this.displayLicense(this.symmetrickey.license)
  //    this.displayKey(this.symmetrickey.userkey);
      //    this.displayInvite(obj); // no need to display invite in firewalla any more
  
      network.get_private_ip((err, ip) => {
        txtfield.ipaddress = ip;
        const ip2 = sysManager.myIp2();
        const otherAddrs = [];
        if (ip2 && iptool.isV4Format(ip2))
          otherAddrs.push(ip2);
        txtfield.ipaddresses = otherAddrs.join(",");
  
        if(obj.r && obj.r.length > 4) {
          txtfield.rr = obj.r.substring(0,4);
        }
  
        log.info("TXT:", JSON.stringify(txtfield, null, 2));
        const serial = platform.getBoardSerial();
        if (platform.isBonjourBroadcastEnabled()) {
          this.intercomm = require('../lib/intercomm.js')(icOptions);
          this.service = this.intercomm.publish(null, FW_ENDPOINT_NAME + serial, 'devhi', 8833, 'tcp', txtfield);
        }
        
  //      this.displayBonjourMessage(txtfield);
        this.storeBonjourMessage(txtfield);
      });
  
    const cmd = "awk '{print $1}' /proc/uptime";
    try {
      const result = await exec(cmd);
      const stdout = result.stdout;
      const stderr = result.stderr;
      if (stderr) {
        log.warn("Unexpected result of uptime: " + stderr);
      }
      if (stdout) {
        const seconds = stdout.replace(/\n$/, '');
        log.forceInfo("Time elapsed since system boot: " + seconds);
      }
    } catch (err) {
      log.warn("Failed to get system uptime.", err);
    }

    await platform.ledReadyForPairing();
    const rid = obj.r;
    while (true) {
      const result = await this.checkInvitation(rid);
      switch(result.status) {
        case "success":
        case "expired":
          this.stopBroadcast();
          return result;
          break;

        default:
          await delay(this.checkInterval * 1000)
          break;
      }
    }
  }

  stopBroadcast() {
    if(platform.isBonjourBroadcastEnabled() && this.intercomm) {
      this.service && this.intercomm.stop(this.service);
      this.intercomm.bye();
    }
    this.unsetBonjourMessage();
  }
}

module.exports = FWInvitation;
