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

const log = require('../net2/logger.js')(__filename);

const f = require('../net2/Firewalla.js');
const iptables = require('./IptablesControl.js');
const ipset = require('./IpsetControl.js');
const tlsset = require('./TLSSetControl.js');
const SensorEventManager = require('../sensor/SensorEventManager.js').getInstance();
const sysManager = require('../net2/SysManager.js');

const { execFile } = require('child-process-promise');
const { spawnQuiet } = require('../util/util.js');

// far above the 2-3 rounds seen on boxes, a steady flow of new rules goes back to the queuing timer after that
const MAX_INIT_ROUNDS = 10;

// BlockControl class coordinates multiple modules (ipset, iptables, tlsset) to apply networking rules efficiently.
// It maintains a state machine to align changes across modules
class BlockControl {
  constructor() {
    this.queuingTimer = null;
    this.queuingTimeout = 5000; // 5 seconds
    this.processingPromise = null;
    this.needRefreshConnmark = false;
    this.connmarkRefreshTimer = null;
    this.startTS = Date.now()

    // Order matters: ipset operations should be applied before iptables rules that may reference sets
    // TLSIpset is depends on iptables rules to create hashset files
    this.modules = [ipset, iptables, tlsset];
    
    // Map module names to module instances
    this.moduleMap = {
      'ipset': ipset,
      'iptables': iptables,
      'tlsset': tlsset
    };
    
    // enable cross-process event handling
    if (f.isMain()) {
      SensorEventManager.on('Control:RuleAdded', (event) => {
        const { module, rule, fromProcess } = event;

        log.debug(`Rule:Added ${module}${fromProcess ? ` (from ${fromProcess})` : ''} ${rule}`);

        // Only call addRule if event is coming from another process
        if (fromProcess && fromProcess !== 'FireMain') {
          const control = this.moduleMap[module];
          if (control && typeof control.addRule === 'function') {
            control.addRule(rule).catch(err => {
              log.error(`Error calling addRule on ${control}:`, err);
            });
          }
        }

        // Always coordinate timing (skip in autonomous state — addRule executes inline)
        if (this.state !== 'autonomous') {
          if (this.state === 'idle')
            this.enterQueuingState();
          else
            this.refreshQueuingTimer();
        }
        // If in 'processing' or 'initializing' state, rules will be processed when state changes
      });

      // Broadcast initial phase so non-main processes reset their submodule phase
      // when FireMain (re)starts — they should route rules via SEM until FireMain is autonomous.
      this.broadcastPhase('init');

      // Respond to non-main processes asking for current phase (e.g. they restarted
      // and missed the original broadcast).
      SensorEventManager.on('Control:StateRequest', () => {
        this.broadcastPhase(this.state);
      });
    } else {
      // Non-main: don't maintain a state machine. Just mirror FireMain's phase onto submodules
      // so addRule() can choose between inline _execOne (autonomous) and SEM routing (init).
      SensorEventManager.on('Control:StateChanged', (event) => {
        const { phase } = event;
        log.info(`Control:StateChanged received: phase=${phase}`);
        this.setPhase(phase);
      });

      // Ask FireMain for its current phase in case it's already autonomous
      // and we missed the original broadcast.
      SensorEventManager.sendEventToFireMain({
        type: 'Control:StateRequest',
        suppressEventLogging: true,
      });
    }

    // start in 'initializing' state so rules queued before startInitialization() are preserved
    this.state = 'initializing';
  }

  broadcastPhase(phase) {
    SensorEventManager.sendEventToAll({
      type: 'Control:StateChanged',
      phase,
      suppressEventLogging: true,
    });
  }

  /**
   * Propagate phase change to all modules
   */
  setPhase(phase) {
    this.modules.forEach(m => m.setPhase(phase));
  }

  /**
   * Enter queuing state
   */
  enterQueuingState() {
    log.verbose('Entering queuing state');
    this.state = 'queuing';
    
    this.refreshQueuingTimer();
  }

  /**
   * Enter processing state and call modules to process their queued rules
   */
  async enterProcessingState() {
    log.verbose('Entering processing state');
    
    const fromInitialization = this.state === 'initializing';
    this.state = 'processing';
    
    // Pause the timer during processing
    if (this.queuingTimer) {
      clearTimeout(this.queuingTimer);
      this.queuingTimer = null;
    }
    
    // one snapshot of every queue before any module restores, see ModuleControl.takeQueue
    const batches = this.modules.map(module => [module, module.takeQueue()]);
    // Process modules in order to avoid races (e.g. iptables referencing ipset before it's created)
    for (const [module, batch] of batches) try {
      await module.processRules(batch, fromInitialization);
    } catch (err) {
      log.error('Error processing rules', module.name, err);
    }

    log.verbose('All modules completed processing');
    this.enterAutonomousState();
  }

  /**
   * Start the queuing state timer
   */
  refreshQueuingTimer() {
    // a pending timer is not pushed back, a steady flow of rules would keep the queued ones waiting
    if (this.queuingTimer)
      return;

    // Only start timer if not in processing, initializing, or autonomous state
    if (this.state === 'processing' || this.state === 'initializing' || this.state === 'autonomous')
      return
    
    // Set new timer
    this.queuingTimer = setTimeout(() => {
      this.enterProcessingState();
    }, this.queuingTimeout);
  }

  /**
   * Start initialization process
   */
  async callInitScript(attempt = 0) {
    const maxAttempts = 3;
    log.info(`Running iptables setup script, attempt ${attempt + 1} of ${maxAttempts}`);
    try {
      const path = require('path');
      const setupScriptPath = path.join(f.getFirewallaHome(), 'control', 'install_iptables_setup.sh');
      await execFile("sudo", [setupScriptPath, "--dry-run"], { timeout: 60000 });
    } catch (err) {
      log.error(`Error running iptables setup script: ${err.message}`);
      if (attempt + 1 < maxAttempts)
        return this.callInitScript(attempt + 1);
      throw err;
    }
    log.info('Iptables setup script completed successfully');

    // Do NOT flush module queues here: some Rules may be queued before startInitialization()
  }

  /**
   * Finish initialization and enter processing state
   */
  async finishInitialization() {
    log.info('Finishing initialization process');

    if (this.state !== 'initializing') {
      throw new Error('finishInitialization can only be called in initializing state');
    }

    await this.enterProcessingState();

    const totalTimeSec = (Date.now() / 1000 - sysManager.startTS).toFixed(2);
    log.info(`======= Initialization completed, took ${totalTimeSec}s from service start =======`);

    // not awaited, a slow round must not hold the rest of the startup
    this.drainInitialQueue().catch(err => log.error('Failed to drain the rule queues', err.message));
  }

  /**
   * Process the rules queued while the first round ran right away instead of on the queuing timer:
   * OSIPlugin holds the protected devices until the queues are drained, i.e. the autonomous phase
   */
  async drainInitialQueue() {
    let rounds = 1;
    while (this.state === 'queuing' && rounds < MAX_INIT_ROUNDS) {
      await this.enterProcessingState();
      rounds++;
    }
    if (this.state === 'queuing')
      log.warn(`Rules are still being queued after ${rounds} rounds, leaving them to the queuing timer`);
    else
      log.info(`Rule queues are drained after ${rounds} round(s)`);
  }

  /**
   * Enter idle state
   */
  enterAutonomousState() {
    // Clear timers and promises
    if (this.queuingTimer) {
      clearTimeout(this.queuingTimer);
      this.queuingTimer = null;
    }

    this.processingPromise = null;

    // Check if any module has queued rules
    const totalQueuedRules = this.modules.reduce((sum, module) => {
      return sum + (module.getQueuedRuleCount ? module.getQueuedRuleCount() : 0);
    }, 0);

    if (totalQueuedRules > 0) {
      // Enter queuing state if there are queued rules
      this.enterQueuingState();
    } else {
      // Transition modules to inline-execution mode
      // go 'idle' state here if we want the original queue -> process -> idle state machine
      log.verbose('Entering autonomous state');
      this.state = 'autonomous';
      this.setPhase('autonomous');
      this.broadcastPhase('autonomous');
      if (this.needRefreshConnmark) {
        log.verbose('Refreshing connmark after transferring to autonomous state');
        this.refreshConnmark().catch((err) => {
          log.error(`Failed to refresh connmark`, err.message);
        });
        this.needRefreshConnmark = false;
      }
    }
  }

  /**
   * Get current state
   */
  getState() {
    const totalQueuedRules = this.modules.reduce((sum, module) => {
      return sum + (module.getQueuedRuleCount ? module.getQueuedRuleCount() : 0);
    }, 0);
    
    return {
      state: this.state,
      queuedRulesCount: totalQueuedRules,
      modules: this.modules.map(module => ({
        name: module.name || module.constructor.name,
        queuedRulesCount: module.getQueuedRuleCount ? module.getQueuedRuleCount() : 0
      }))
    };
  }

  scheduleRefreshConnmark() {
    if (this.state === 'autonomous') {
      if (this.connmarkRefreshTimer) {
        clearTimeout(this.connmarkRefreshTimer);
      }
      this.connmarkRefreshTimer = setTimeout(() => {
        this.connmarkRefreshTimer = null;
        this.refreshConnmark().catch(err => {
          log.error('Failed to refresh connmark', err.message);
        });
      }, this.queuingTimeout);
    } else {
      this.needRefreshConnmark = true;
    }
  }

  async refreshConnmark() {
    // use conntrack to clear the first bit of connmark on existing connections
    await spawnQuiet('sudo', ['conntrack', '-U', '-m', '0x00000000/0x80000000']).catch((err) => {
      log.verbose(`Failed to clear first bit of connmark on existing IPv4 connections`, err.message);
    });
    await spawnQuiet('sudo', ['conntrack', '-U', '-f', 'ipv6', '-m', '0x00000000/0x80000000']).catch((err) => {
      log.verbose(`Failed to clear first bit of connmark on existing IPv6 connections`, err.message);
    });
  }
}

module.exports = new BlockControl()