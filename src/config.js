import Conf from 'conf';

const schema = {
  vaultPath: {
    type: 'string',
    default: './vaultforge-vault.json',
  },
  defaultCloudProvider: {
    type: ['string', 'null'],
    default: null,
  },
  aws: {
    type: 'object',
    properties: {
      region: { type: 'string', default: 'us-east-1' },
      profile: { type: 'string', default: 'default' },
    },
    default: {},
  },
  gcp: {
    type: 'object',
    properties: {
      projectId: { type: 'string', default: '' },
      keyFile: { type: 'string', default: '' },
    },
    default: {},
  },
  vault: {
    type: 'object',
    properties: {
      address: { type: 'string', default: 'http://127.0.0.1:8200' },
      token: { type: 'string', default: '' },
      mountPath: { type: 'string', default: 'secret' },
    },
    default: {},
  },
  templates: {
    type: 'object',
    properties: {
      dockerCompose: { type: 'string', default: '' },
      kubernetes: { type: 'string', default: '' },
    },
    default: {},
  },
};

export class ConfigManager {
  constructor() {
    this.conf = new Conf({
      projectName: 'vaultforge',
      schema,
      defaults: {
        vaultPath: './vaultforge-vault.json',
        defaultCloudProvider: null,
        aws: { region: 'us-east-1', profile: 'default' },
        gcp: { projectId: '', keyFile: '' },
        vault: { address: 'http://127.0.0.1:8200', token: '', mountPath: 'secret' },
        templates: { dockerCompose: '', kubernetes: '' },
      },
    });
  }

  get(key) {
    return this.conf.get(key);
  }

  set(key, value) {
    this.conf.set(key, value);
  }

  getAll() {
    return this.conf.store;
  }

  reset() {
    this.conf.clear();
  }
}
