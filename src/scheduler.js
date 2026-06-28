import cron from 'node-cron';
import { generateSecret } from './generator.js';
import { VaultManager } from './vault.js';

export class Scheduler {
  constructor(vaultPath) {
    this.vault = new VaultManager(vaultPath);
    this.tasks = [];
  }

  start(passphrase, schedule, secretName, options = {}) {
    this.vault.unlock(passphrase);
    const task = cron.schedule(schedule, async () => {
      try {
        const secret = this.vault.getSecret(secretName);
        const newValue = generateSecret({
          length: options.length || 32,
          type: options.type || 'base64',
        });
        const user = options.user || 'scheduler';
        this.vault.rotateSecret(secretName, newValue, user, passphrase);
        console.log(`[${new Date().toISOString()}] Rotated "${secretName}"`);
      } catch (err) {
        console.error(`[${new Date().toISOString()}] Rotation failed for "${secretName}":`, err.message);
      }
    });
    this.tasks.push({ secretName, schedule, task });
    return task;
  }

  stopAll() {
    for (const { task, secretName } of this.tasks) {
      task.stop();
      console.log(`Stopped rotation for "${secretName}"`);
    }
    this.tasks = [];
  }
}
