import assert from 'node:assert/strict';
import {
  type ClientContext,
  type IDaaSCredentialProvider,
  HttpException,
  ConfigException,
  DefaultHttpClient,
  resolveTransportConfiguration,
} from '@cloud-idaas/core-sdk';
import { IDaaSPamClient, AklessProviderBuilder, CachedCloudCredentialProvider } from '../src';

const provider: IDaaSCredentialProvider = {
  getAccessToken: () => Promise.resolve('token'),
  getCredential: () =>
    Promise.resolve({
      accessToken: 'token',
      tokenType: 'Bearer',
      expiresIn: 3600,
      expiresAt: Date.now() / 1000 + 3600,
    }),
};
function context(external = false): ClientContext {
  return {
    configuration: {
      idaasInstanceId: 'instance',
      clientId: 'client',
      issuer: 'https://issuer.example',
      tokenEndpoint: 'https://issuer.example/token',
      developerApiEndpoint: 'https://pam.example',
      scope: 'resource|read',
      authnConfiguration: { authnMethod: 'CLIENT_SECRET_POST' },
    },
    transport: resolveTransportConfiguration({
      httpConfiguration: { useHttpsProxy: false, readTimeout: 2300 },
      ...(external ? { httpClient: { send: () => Promise.reject(new Error()) } } : {}),
    }),
    getCredentialProvider: () => Promise.resolve(provider),
  };
}
describe('PAM context and transport ownership', () => {
  it('rejects a context without a frozen route before opening a connection', () => {
    for (const transport of [undefined, null]) {
      const incomplete = Object.assign(context(), { transport });
      assert.throws(
        () =>
          new IDaaSPamClient({
            clientContext: incomplete,
            httpConfiguration: { readTimeout: 3500 },
          }),
        { errorCode: 'PamTransportConfigurationRequired' },
      );
    }
  });
  it('uses the frozen route on timeout changes and isolates explicit proxy overrides', async () => {
    const { createServer } = await import('node:http');
    const hits: number[] = [];
    const servers = [407, 502].map((status) => {
      const server = createServer();
      server.on('connect', (_request, socket) => {
        hits.push(status);
        socket.end(`HTTP/1.1 ${status} Refused\r\nContent-Length: 0\r\nConnection: close\r\n\r\n`);
      });
      return server;
    });
    const previous = process.env.HTTPS_PROXY;
    const enabled = process.env.IDAAS_USE_HTTPS_PROXY;
    try {
      const [a, b] = await Promise.all(
        servers.map(async (server) => {
          await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
          const address = server.address();
          assert.ok(address && typeof address === 'object');
          return `http://127.0.0.1:${address.port}`;
        }),
      );
      assert.ok(a && b);
      process.env.IDAAS_USE_HTTPS_PROXY = 'true';
      process.env.HTTPS_PROXY = a;
      const transport = resolveTransportConfiguration();
      process.env.HTTPS_PROXY = b;
      const selected = { ...context(), transport };
      for (const expected of [407, 502, 407]) {
        const httpConfiguration =
          expected === 407 ? { readTimeout: 3500 } : { useHttpsProxy: true, httpsProxy: b };
        const consumer = new IDaaSPamClient({ clientContext: selected, httpConfiguration });
        try {
          await assert.rejects(consumer.getApiKey('fixture'), (error: unknown) => {
            assert.ok(error instanceof HttpException);
            assert.equal(error.context?.proxyStatus, expected);
            return true;
          });
        } finally {
          await consumer.close();
        }
      }
      assert.deepEqual(hits, [407, 502, 407]);
    } finally {
      if (previous === undefined) delete process.env.HTTPS_PROXY;
      else process.env.HTTPS_PROXY = previous;
      if (enabled === undefined) delete process.env.IDAAS_USE_HTTPS_PROXY;
      else process.env.IDAAS_USE_HTTPS_PROXY = enabled;
      await Promise.all(
        servers.map((server) => new Promise<void>((resolve) => server.close(() => resolve()))),
      );
    }
  });
  it('enforces HUMAN TLS on the effective override and known unsafe injected clients through Core', () => {
    const selected: ClientContext = {
      ...context(),
      configuration: {
        ...context().configuration,
        deviceAuthorizationEndpoint: 'https://issuer.example/device',
        authnConfiguration: {
          authnMethod: 'OIDC',
          identityType: 'HUMAN',
          clientDeployEnvironment: 'COMPUTER',
          applicationFederatedCredentialName: 'federation',
        },
      },
    };
    const unsafe = resolveTransportConfiguration({
      httpConfiguration: { useHttpsProxy: false, unsafeIgnoreSslCert: true },
    });
    for (const options of [
      { httpConfiguration: { unsafeIgnoreSslCert: true } },
      { transportConfiguration: unsafe },
    ])
      assert.throws(() => new IDaaSPamClient({ clientContext: selected, ...options }), {
        errorCode: 'HumanTlsVerificationRequired',
      });
    const borrowed = DefaultHttpClient.fromTransportConfiguration(unsafe);
    try {
      assert.throws(() => new IDaaSPamClient({ clientContext: selected, httpClient: borrowed }), {
        errorCode: 'HumanTlsVerificationRequired',
      });
    } finally {
      borrowed.close();
    }
  });
  it('rejects cloud retrieval after closure without starting a borrowed PAM source', async () => {
    let reads = 0;
    const cloud = new CachedCloudCredentialProvider(
      {
        roleExternalId: 'role',
        pamClient: {
          obtainAccessCredential() {
            reads++;
            return Promise.resolve({});
          },
        },
      },
      () => ({ expiration: new Date(Date.now() + 60000).toISOString() }),
    );
    cloud.close();
    await assert.rejects(cloud.getCredentials(), { errorCode: 'Closed' });
    assert.equal(reads, 0);
  });
  it('uses the explicit context provider and never queries the default factory', async () => {
    let scopes: (string | undefined)[] = [];
    let calls = 0;
    const selected = {
      ...context(),
      getCredentialProvider: (scope?: string) => {
        scopes.push(scope);
        return Promise.resolve(provider);
      },
    };
    const pam = IDaaSPamClient.builder()
      .clientContext(selected)
      .httpClient({
        send: (request) => {
          calls++;
          assert.ok(request.url.includes('/v2/instance/'));
          return Promise.resolve({
            statusCode: 200,
            headers: {},
            body: '{"credentialContent":{"apiKeyContent":{"apiKey":"value"}}}',
          });
        },
      })
      .build();
    assert.equal(await pam.getApiKey('id'), 'value');
    assert.equal(calls, 1);
    assert.deepEqual(scopes, ['urn:cloud:idaas:pam|.all']);
    pam.close();
  });
  it('requires independent routing for external snapshots and accepts explicit overrides', () => {
    const external = context(true);
    assert.throws(() => new IDaaSPamClient({ clientContext: external }), {
      errorCode: 'PamTransportConfigurationRequired',
    });
    const raw = IDaaSPamClient.builder()
      .clientContext(external)
      .httpConfiguration({ useHttpsProxy: false })
      .build();
    raw.close();
    const snapshot = IDaaSPamClient.builder()
      .clientContext(external)
      .transportConfiguration(context().transport)
      .build();
    snapshot.close();
    assert.throws(
      () =>
        new IDaaSPamClient({
          clientContext: external,
          httpConfiguration: {},
          transportConfiguration: context().transport,
        }),
      ConfigException,
    );
  });
  it('requires an explicit provider when overriding the selected context instance and rejects HTTP before token access', () => {
    assert.throws(
      () => new IDaaSPamClient({ clientContext: context(), idaasInstanceId: 'other' }),
      { errorCode: 'InvalidCredentialProvider' },
    );
    const explicit = new IDaaSPamClient({
      clientContext: context(),
      idaasInstanceId: 'other',
      credentialProvider: provider,
    });
    explicit.close();
    let reads = 0;
    assert.throws(
      () =>
        new IDaaSPamClient({
          clientContext: {
            ...context(),
            getCredentialProvider() {
              reads++;
              return Promise.resolve(provider);
            },
          },
          developerApiEndpoint: 'http://pam.example',
        }),
      { errorCode: 'InvalidEndpoint' },
    );
    assert.equal(reads, 0);
  });
  it('keeps token transport failures classified through PAM and creates independent observer errors', async () => {
    const upstream = new HttpException('private-input', 'ReadTimeOut', {
      context: { operation: 'token', phase: 'read' },
    });
    const pam = new IDaaSPamClient({
      clientContext: context(),
      credentialProvider: { ...provider, getAccessToken: () => Promise.reject(upstream) },
    });
    const errors = await Promise.all([
      pam.getApiKey('a').catch((error) => error),
      pam.getApiKey('b').catch((error) => error),
    ]);
    for (const error of errors) {
      assert.ok(error instanceof HttpException);
      assert.equal(error.errorCode, 'ReadTimeOut');
      assert.equal(error.context?.operation, 'token');
      assert.ok(!error.message.includes('private-input'));
    }
    assert.notEqual(errors[0], errors[1]);
    assert.equal(upstream.message, 'private-input');
    pam.close();
  });
  it('detaches pending token and HTTP waits on close while leaving injected resources open', async () => {
    for (const stage of ['token', 'http']) {
      let started!: () => void;
      const ready = new Promise<void>((resolve) => {
        started = resolve;
      });
      let closed = 0;
      const borrowed = {
        send() {
          started();
          return new Promise<never>(() => {});
        },
        close() {
          closed++;
        },
      };
      const pam = new IDaaSPamClient({
        clientContext: context(),
        credentialProvider:
          stage === 'token'
            ? {
                ...provider,
                getAccessToken() {
                  started();
                  return new Promise<never>(() => {});
                },
              }
            : provider,
        httpClient: borrowed,
      });
      const pending = assert.rejects(pam.getApiKey('id'), { errorCode: 'Closed' });
      await ready;
      pam.close();
      await pending;
      assert.equal(closed, 0);
    }
  });
  it('forwards the shared cloud builder transport options unchanged', () => {
    const selected = context();
    const builder = new AklessProviderBuilder((options) => options);
    const result = builder
      .roleExternalId('role')
      .clientContext(selected)
      .transportConfiguration(selected.transport)
      .httpConfiguration({ useHttpsProxy: false })
      .build();
    assert.equal(result.clientContext, selected);
    assert.equal(result.transportConfiguration, selected.transport);
    assert.equal(result.httpConfiguration?.useHttpsProxy, false);
  });
});
