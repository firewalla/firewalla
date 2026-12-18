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

const log = require('../../net2/logger.js')(__filename);

const express = require('express');
const router = express.Router();

const HostManager = require('../../net2/HostManager.js');
const hostManager = new HostManager();

const flowTool = require('../../net2/FlowTool');

const HostTool = require('../../net2/HostTool');
const hostTool = new HostTool();

const NetBotTool = require('../../net2/NetBotTool');
const netBotTool = new NetBotTool();

const flowUtil = require('../../net2/FlowUtil.js');

router.get('/all',
  (req, res, next) => {
    let json = {};
    hostManager.hostsInfoForInit(json)
      .then(() => {
        res.json(json);
      }).catch((err) => {
        res.status(500).send('');
      });
  });

const MAX_PSEUDONYM_MACS = 1000;

// DAP checks this to learn the box pseudonymizes MACs (404 on older firewalla), then reads the key file itself
router.get('/pseudonyms/keyId', async (req, res) => {
  try {
    const { keyId } = await flowUtil.getMacPseudonymizer();
    res.json({ keyId });
  } catch (err) {
    res.status(503).json({ error: 'MAC pseudonym key unavailable' });
  }
});

// MAC -> the pseudonym identify uploads, for support lookups and to cross-check DAP.
// Local API only: the MAC to pseudonym mapping must not reach the cloud relay.
router.post('/pseudonyms', async (req, res) => {
  const macs = req.body && req.body.macs;
  if (!Array.isArray(macs) || macs.length === 0 || macs.length > MAX_PSEUDONYM_MACS
    || !macs.every(mac => typeof mac === 'string' && hostTool.isMacAddress(mac))) {
    res.status(400).json({ error: `macs must be 1 to ${MAX_PSEUDONYM_MACS} MAC addresses` });
    return;
  }
  let pseudonymizer;
  try {
    pseudonymizer = await flowUtil.getMacPseudonymizer();
  } catch (err) {
    res.status(503).json({ error: 'MAC pseudonym key unavailable' });
    return;
  }
  const pseudonyms = {};
  for (const mac of macs)
    pseudonyms[mac.toUpperCase()] = pseudonymizer.pseudonymize(mac);
  log.verbose('MAC pseudonyms served', macs.length);
  res.json({ keyId: pseudonymizer.keyId, pseudonyms });
});

router.get('/:host',
           (req, res, next) => {
             let host = req.params.host;

             if(host === "system") {
               hostManager.toJson().then(json => {
                 res.json(json)
               }).catch(err => {
                 log.error(err)
                 res.status(500).send("")
               })
             } else {
               hostManager.getHostAsync(host).then(h => {
                 h.loadPolicy((err) => {
                   if(err) {
                     res.status(500).send("");
                     return;
                   }

                   let jsonObj = h.toJson();
                   const options = { mac: h.o.mac }

                   Promise.all([
                     flowTool.prepareRecentFlows(options).then( res => { jsonObj.flows = {recent: res}; }),
                     netBotTool.prepareTopUploadFlows(jsonObj, options),
                     netBotTool.prepareTopDownloadFlows(jsonObj, options),
                     netBotTool.prepareDetailedFlows(jsonObj, 'app', options),
                     netBotTool.prepareDetailedFlows(jsonObj, 'category', options),
                   ]).then(() => {
                     res.json(jsonObj);
                   }).catch(err => {
                     log.error(err)
                     res.status(500).send()
                   })
                 })
               }).catch((err) => {
                 log.error(err)
                 res.status(404);
                 res.send("");
               });
             }
           });

router.post('/:host/manualSpoofOn',
           (req, res, next) => {
             let host = req.params.host;
             (async() =>{
               let h = await hostTool.getIPv4Entry(host)
               let mac = h.mac
               await hostTool.updateMACKey({
                 mac: mac,
                 manualSpoof: "1"
               })
               res.json({})
             })().catch((err) => {
             res.status(500).json({error: err});
             })
           })

router.post('/:host/manualSpoofOff',
           (req, res, next) => {
             let host = req.params.host;
             (async() =>{
               let h = await hostTool.getIPv4Entry(host)
               let mac = h.mac
               await hostTool.updateMACKey({
                 mac: mac,
                 manualSpoof: "0"
               })
               res.json({})
             })().catch((err) => {
               res.status(500).json({error: err});
             })
           })


router.get('/:host/recentFlow',
  (req, res, next) => {
    let host = req.params.host;

    flowTool.prepareRecentFlows({mac:host})
      .then((conns) => {
        res.json(conns);
      }).catch((err) => {
      res.status(500).json({error: err});
    })
  });


router.get('/:host/topDownload',
  (req, res, next) => {
    let host = req.params.host;
    let json = {};

    return (async() =>{
      let h = await hostManager.getHostAsync(host);
      let mac = h.o && h.o.mac;
      if(!mac) {
        return;
      }
      await netBotTool.prepareTopDownloadFlows(json, { mac });
    })()
    .then(() => res.json(json))
    .catch((err) => {
      log.error("Got error when calling topDownload:", err);
      res.status(404);
      res.send("");
    })
  });

router.get('/:host/topUpload',
  (req, res, next) => {
    let host = req.params.host;
    let json = {};

    return (async() =>{
      let h = await hostManager.getHostAsync(host);
      let mac = h.o && h.o.mac;
      if(!mac) {
        return;
      }
      await netBotTool.prepareTopUploadFlows(json, { mac });
    })()
    .then(() => res.json(json))
    .catch((err) => {
      log.error("Got error when calling topUpload:", err);
      res.status(404);
      res.send("");
    })
  });

module.exports = router;
