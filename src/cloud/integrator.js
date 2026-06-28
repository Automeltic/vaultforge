export class CloudIntegrator {
  constructor(provider, config) {
    this.provider = provider;
    this.config = config;
  }

  async push(secretName, secretValue) {
    switch (this.provider) {
      case 'aws':
        return this._pushAWS(secretName, secretValue);
      case 'gcp':
        return this._pushGCP(secretName, secretValue);
      case 'vault':
        return this._pushVault(secretName, secretValue);
      default:
        throw new Error(`Unknown provider: ${this.provider}`);
    }
  }

  async pull(secretName) {
    switch (this.provider) {
      case 'aws':
        return this._pullAWS(secretName);
      case 'gcp':
        return this._pullGCP(secretName);
      case 'vault':
        return this._pullVault(secretName);
      default:
        throw new Error(`Unknown provider: ${this.provider}`);
    }
  }

  async list() {
    switch (this.provider) {
      case 'aws':
        return this._listAWS();
      case 'gcp':
        return this._listGCP();
      case 'vault':
        return this._listVault();
      default:
        throw new Error(`Unknown provider: ${this.provider}`);
    }
  }

  async _pushAWS(name, value) {
    const { SecretsManagerClient, CreateSecretCommand, UpdateSecretCommand } = await import('@aws-sdk/client-secrets-manager');
    const client = new SecretsManagerClient({ region: this.config.region || 'us-east-1' });
    try {
      await client.send(new CreateSecretCommand({ Name: name, SecretString: value }));
    } catch (err) {
      if (err.name === 'ResourceExistsException') {
        await client.send(new UpdateSecretCommand({ SecretId: name, SecretString: value }));
      } else {
        throw err;
      }
    }
  }

  async _pullAWS(name) {
    const { SecretsManagerClient, GetSecretValueCommand } = await import('@aws-sdk/client-secrets-manager');
    const client = new SecretsManagerClient({ region: this.config.region || 'us-east-1' });
    const response = await client.send(new GetSecretValueCommand({ SecretId: name }));
    return response.SecretString;
  }

  async _listAWS() {
    const { SecretsManagerClient, ListSecretsCommand } = await import('@aws-sdk/client-secrets-manager');
    const client = new SecretsManagerClient({ region: this.config.region || 'us-east-1' });
    const response = await client.send(new ListSecretsCommand({}));
    return (response.SecretList || []).map(s => s.Name);
  }

  async _pushGCP(name, value) {
    const { SecretManagerServiceClient } = await import('@google-cloud/secret-manager');
    const client = new SecretManagerServiceClient();
    const parent = `projects/${this.config.projectId || process.env.GCP_PROJECT_ID}`;
    try {
      const [secret] = await client.createSecret({
        parent,
        secretId: name,
        secret: { replication: { automatic: {} } },
      });
      await client.addSecretVersion({ parent: secret.name, payload: { data: Buffer.from(value, 'utf-8') } });
    } catch (err) {
      if (err.code === 6) {
        const [versions] = await client.listSecretVersions({ parent: `projects/${this.config.projectId}/secrets/${name}` });
        const existing = versions.find(v => v.state === 'ENABLED');
        if (existing) {
          await client.destroySecretVersion({ name: existing.name });
        }
        await client.addSecretVersion({
          parent: `projects/${this.config.projectId}/secrets/${name}`,
          payload: { data: Buffer.from(value, 'utf-8') },
        });
      } else {
        throw err;
      }
    }
  }

  async _pullGCP(name) {
    const { SecretManagerServiceClient } = await import('@google-cloud/secret-manager');
    const client = new SecretManagerServiceClient();
    const [version] = await client.accessSecretVersion({
      name: `projects/${this.config.projectId}/secrets/${name}/versions/latest`,
    });
    return version.payload.data.toString('utf-8');
  }

  async _listGCP() {
    const { SecretManagerServiceClient } = await import('@google-cloud/secret-manager');
    const client = new SecretManagerServiceClient();
    const parent = `projects/${this.config.projectId || process.env.GCP_PROJECT_ID}`;
    const [secrets] = await client.listSecrets({ parent });
    return secrets.map(s => s.name.split('/').pop());
  }

  async _pushVault(name, value) {
    const vault = await import('node-vault');
    const client = vault.default({
      apiVersion: 'v1',
      endpoint: this.config.address || process.env.VAULT_ADDR || 'http://127.0.0.1:8200',
      token: this.config.token || process.env.VAULT_TOKEN,
    });
    const mountPath = this.config.mountPath || 'secret';
    await client.write(`${mountPath}/data/${name}`, { data: { value } });
  }

  async _pullVault(name) {
    const vault = await import('node-vault');
    const client = vault.default({
      apiVersion: 'v1',
      endpoint: this.config.address || process.env.VAULT_ADDR || 'http://127.0.0.1:8200',
      token: this.config.token || process.env.VAULT_TOKEN,
    });
    const mountPath = this.config.mountPath || 'secret';
    const result = await client.read(`${mountPath}/data/${name}`);
    return result.data.data.value;
  }

  async _listVault() {
    const vault = await import('node-vault');
    const client = vault.default({
      apiVersion: 'v1',
      endpoint: this.config.address || process.env.VAULT_ADDR || 'http://127.0.0.1:8200',
      token: this.config.token || process.env.VAULT_TOKEN,
    });
    const mountPath = this.config.mountPath || 'secret';
    try {
      const result = await client.list(`${mountPath}/metadata`);
      return result.data.keys || [];
    } catch {
      return [];
    }
  }
}
