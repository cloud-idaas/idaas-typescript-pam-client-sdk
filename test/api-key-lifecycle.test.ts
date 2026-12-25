import { strict as assert } from 'node:assert';
import { type HttpRequest, isIDaaSException } from '@cloud-idaas/core-sdk';
import { IDaaSPamClient } from '../src';

function fixture() {
  const logs: unknown[] = [];
  const requests: HttpRequest[] = [];
  let body: unknown = { credentialContent: { apiKeyContent: { apiKey: 'synthetic-first' } } };
  let observerThrows = false;
  const client = new IDaaSPamClient({
    idaasInstanceId: 'instance',
    developerApiEndpoint: 'https://pam.example',
    credentialProvider: {
      async getCredential() {
        return {
          accessToken: 'synthetic-bearer',
          tokenType: 'Bearer',
          expiresIn: 3600,
          expiresAt: Date.now() / 1000 + 3600,
        };
      },
      async getAccessToken() {
        return 'synthetic-bearer';
      },
    },
    httpClient: {
      async send(request) {
        requests.push(request);
        return { statusCode: 200, headers: {}, body: JSON.stringify(body) };
      },
    },
    logger: {
      info(...args: unknown[]) {
        logs.push(args);
        if (observerThrows) throw new Error('Synthetic observer failure');
      },
      warn() {},
      error() {},
    },
  });
  return {
    client,
    logs,
    requests,
    respond(value: unknown) {
      body = value;
    },
    failObserver() {
      observerThrows = true;
    },
  };
}

describe('API key response lifecycle', () => {
  it('returns explicit null between valid responses without retaining the previous key', async () => {
    const f = fixture();
    try {
      assert.equal(await f.client.getApiKey('credential'), 'synthetic-first');
      f.respond({ credentialContent: { apiKeyContent: null } });
      assert.equal(await f.client.getApiKey('credential'), null);
      assert.deepEqual(f.logs, [['pam_api_key', { status: 'not_available' }]]);
      f.respond({ credentialContent: { apiKeyContent: { apiKey: 'synthetic-next' } } });
      assert.equal(await f.client.getApiKey('credential'), 'synthetic-next');
      assert.equal(f.requests.length, 3);
      assert(
        f.requests.every((request) => request.headers?.authorization === 'Bearer synthetic-bearer'),
      );
      assert(!JSON.stringify(f.logs).includes('synthetic-'));
    } finally {
      f.client.close();
    }
  });

  it('keeps explicit null when OAuth fields coexist and does not log their secret', async () => {
    const f = fixture();
    try {
      assert.equal(await f.client.getApiKey('credential'), 'synthetic-first');
      f.respond({
        credentialContent: {
          apiKeyContent: null,
          oauthClientContent: { clientId: 'synthetic-client', clientSecret: 'synthetic-secret' },
        },
      });
      assert.equal(await f.client.getApiKey('credential'), null);
      assert.deepEqual(f.logs, [['pam_api_key', { status: 'not_available' }]]);
    } finally {
      f.client.close();
    }
  });

  it('returns null and remains reusable when the INFO observer throws', async () => {
    const f = fixture();
    try {
      assert.equal(await f.client.getApiKey('credential'), 'synthetic-first');
      f.failObserver();
      f.respond({ credentialContent: { apiKeyContent: null } });
      assert.equal(await f.client.getApiKey('credential'), null);
      f.respond({ credentialContent: { apiKeyContent: { apiKey: 'synthetic-next' } } });
      assert.equal(await f.client.getApiKey('credential'), 'synthetic-next');
    } finally {
      f.client.close();
    }
  });

  for (const [name, malformed] of [
    ['missing content', {}],
    ['null content', { credentialContent: null }],
    ['missing key', { credentialContent: {} }],
    ['null key value', { credentialContent: { apiKeyContent: { apiKey: null } } }],
    ['empty key value', { credentialContent: { apiKeyContent: { apiKey: '' } } }],
    ['malformed OAuth', { credentialContent: { oauthClientContent: { clientId: 'client' } } }],
  ] as const) {
    it(`rejects ${name} after a valid read and recovers with the same client`, async () => {
      const f = fixture();
      try {
        assert.equal(await f.client.getApiKey('credential'), 'synthetic-first');
        f.respond(malformed);
        await assert.rejects(f.client.getApiKey('credential'), isIDaaSException);
        assert.deepEqual(f.logs, []);
        f.respond({ credentialContent: { apiKeyContent: { apiKey: 'synthetic-recovered' } } });
        assert.equal(await f.client.getApiKey('credential'), 'synthetic-recovered');
        assert.equal(f.requests.length, 3);
      } finally {
        f.client.close();
      }
    });
  }
});
