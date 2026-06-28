import Handlebars from 'handlebars';
import { readFileSync, writeFileSync, existsSync } from 'node:fs';

export class Injector {
  constructor(vaultManager) {
    this.vault = vaultManager;
  }

  injectDockerCompose(templatePath, outputPath, secrets) {
    const content = readFileSync(templatePath, 'utf-8');
    const template = Handlebars.compile(content);
    const result = template(secrets);
    if (outputPath) {
      writeFileSync(outputPath, result, 'utf-8');
    }
    return result;
  }

  injectKubernetes(templatePath, outputPath, secrets) {
    const content = readFileSync(templatePath, 'utf-8');
    const template = Handlebars.compile(content);
    const result = template(secrets);
    if (outputPath) {
      writeFileSync(outputPath, result, 'utf-8');
    }
    return result;
  }

  injectEnv(templatePath, outputPath, secrets) {
    let content;
    if (templatePath && existsSync(templatePath)) {
      content = readFileSync(templatePath, 'utf-8');
    } else {
      content = Object.keys(secrets).map(k => `{{${k}}}`).join('\n');
    }
    const template = Handlebars.compile(content);
    const result = template(secrets);
    if (outputPath) {
      writeFileSync(outputPath, result, 'utf-8');
    }
    return result;
  }

  generateEnvExport(secrets) {
    const lines = [];
    for (const [key, value] of Object.entries(secrets)) {
      lines.push(`export ${key}='${value.replace(/'/g, "'\\''")}'`);
    }
    return lines.join('\n');
  }

  injectFile(templatePath, outputPath, secrets) {
    const content = readFileSync(templatePath, 'utf-8');
    const template = Handlebars.compile(content);
    const result = template(secrets);
    if (outputPath) {
      writeFileSync(outputPath, result, 'utf-8');
    }
    return result;
  }
}
