import { strict as assert } from 'node:assert';
import {
  ClientException,
  DefaultHttpClient,
  type HttpClient,
  type HttpRequest,
  ServerException,
} from '@cloud-idaas/core-sdk';
import { IDaaSPamClient, credentialExpiration } from '../src';

// Request paths and fields follow @alicloud/eiam-developerapi20220225@1.9.0.
describe('PAM Developer API contract', () => {
  const requests: HttpRequest[] = [];
  let bearerReads = 0;
  const provider = {
    async getCredential() {
      return {
        accessToken: 'bearer',
        tokenType: 'Bearer',
        expiresIn: 3600,
        expiresAt: Date.now() / 1000 + 3600,
      };
    },
    async getAccessToken() {
      bearerReads++;
      return 'bearer';
    },
  };
  function client(): IDaaSPamClient {
    const http: HttpClient = {
      async send(request) {
        requests.push(request);
        const path = new URL(request.url).pathname;
        const body = path.endsWith('/obtain')
          ? { credentialContent: { apiKeyContent: { apiKey: 'api-key' } } }
          : /\/(generateJwt|obtainJwt|obtainJwtByDerivedShortToken)$/.test(path)
            ? {
                authenticationTokenId: 'id',
                jwtContent: { jwtValue: 'jwt', derivedShortToken: 'short' },
              }
            : path.endsWith('/authenticationTokens')
              ? {
                  entities: [{ authenticationTokenId: 'id', revoked: false }],
                  nextToken: 'next',
                  totalCount: 1,
                  maxResults: 2,
                }
              : path.endsWith('/validate')
                ? { active: false }
                : path.endsWith('/obtainAccessCredential')
                  ? {
                      cloudAccountRoleAccessCredential: {
                        accessCredentialExpiresAt: Date.now() / 1000 + 3600,
                        awsStsToken: { accessKeyId: 'ak' },
                      },
                    }
                  : {};
        return { statusCode: 200, headers: {}, body: JSON.stringify(body) };
      },
    };
    return IDaaSPamClient.builder()
      .developerApiEndpoint('https://pam.example')
      .idaasInstanceId('instance/one')
      .credentialProvider(provider)
      .httpClient(http)
      .build();
  }
  beforeEach(() => {
    requests.length = 0;
    bearerReads = 0;
  });
  it('rejects a plaintext Developer API endpoint before reading the bearer', () => {
    assert.throws(
      () =>
        new IDaaSPamClient({
          developerApiEndpoint: 'http://pam.example',
          idaasInstanceId: 'instance',
          credentialProvider: provider,
        }),
      (error: unknown) => error instanceof ClientException && error.errorCode === 'InvalidEndpoint',
    );
    assert.equal(bearerReads, 0);
  });

  it('validates STS duration before requesting a bearer and preserves query and User-Agent semantics', async () => {
    const pam = client();
    try {
      for (const invalid of [899, 43201, 900.5, NaN, Infinity, '1800', null]) {
        await assert.rejects(pam.obtainAccessCredential('role', undefined, invalid as number), {
          errorCode: 'InvalidConfiguration',
        });
      }
      for (const invalidComponent of [1800, 0, false]) {
        await assert.rejects(
          pam.obtainAccessCredential('role', invalidComponent as unknown as string),
          {
            errorCode: 'InvalidUserAgent',
            message: /durationSeconds as the third argument/,
          },
        );
      }
      assert.equal(bearerReads, 0);
      // JavaScript callers historically used null to omit the adapter component.
      await pam.obtainAccessCredential('role', null as unknown as string, 1800);
      assert.equal(new URL(requests[0]!.url).searchParams.get('durationSeconds'), '1800');
      assert.ok(!requests[0]!.headers!['user-agent']!.includes('null'));
      assert.match(
        requests[0]!.headers!['user-agent']!,
        /^idaas-typescript-pam-client-sdk\/\S+ idaas-typescript-core-sdk\/\S+ Node\.js\/\S+ OS\([^;]+; [^)]+\)/,
      );
      await pam.obtainAccessCredential('role', 'bad component\r\n');
      assert.match(
        requests[requests.length - 1]!.headers!['user-agent']!,
        /^idaas-typescript-pam-client-sdk\/\S+ idaas-typescript-core-sdk\/\S+ Node\.js\/\S+ OS\([^;]+; [^)]+\)/,
      );
      for (const seconds of [undefined, 900, 1800, 43200]) {
        await pam.obtainAccessCredential('role', 'idaas-adapter/1.2.3', seconds);
        const request = requests[requests.length - 1]!;
        assert.equal(
          new URL(request.url).searchParams.get('durationSeconds'),
          seconds?.toString() ?? null,
        );
        assert.match(
          request.headers!['user-agent']!,
          /^idaas-adapter\/1\.2\.3 idaas-typescript-pam-client-sdk\/\S+ idaas-typescript-core-sdk\/\S+ Node\.js\/\S+ OS\([^;]+; [^)]+\)/,
        );
      }
    } finally {
      pam.close();
    }
  });
  it('treats nextToken=null as the end of pagination rather than invalid credentials', async () => {
    const pam = new IDaaSPamClient({
      developerApiEndpoint: 'https://pam.example',
      idaasInstanceId: 'i',
      credentialProvider: provider,
      httpClient: {
        async send() {
          return { statusCode: 200, headers: {}, body: '{"entities":[],"nextToken":null}' };
        },
      },
    });
    assert.deepEqual(await pam.listAuthenticationTokens('consumer', 'provider'), { entities: [] });
    pam.close();
  });
  it('uses injected providers without the default factory and retrieves API keys by identifier with Bearer authentication', async () => {
    const pam = client();
    assert.equal(await pam.getApiKey('credential +/'), 'api-key');
    assert.equal(
      new URL(requests[0]!.url).pathname,
      '/v2/instance%2Fone/credentials/_/actions/obtain',
    );
    assert.equal(
      new URL(requests[0]!.url).searchParams.get('credentialIdentifier'),
      'credential +/',
    );
    assert.equal(requests.length, 1);
    assert.equal(requests[0]!.headers?.authorization, 'Bearer bearer');
    assert.equal(bearerReads, 1);
    pam.close();
  });
  it('generates and retrieves JWTs, including short-token exchange, through server APIs', async () => {
    const pam = client();
    const generated = await pam.generateJwtAuthenticationToken('provider', 'subject', ['aud'], {
      includeDerivedShortToken: false,
      customClaims: { tenant: 'one' },
    });
    assert.equal(generated.authenticationTokenId, 'id');
    assert.equal(generated.jwtContent.jwtValue, 'jwt');
    assert.equal(JSON.parse(requests[0]!.body!).includeDerivedShortToken, false);
    assert.equal((await pam.obtainJwtAuthenticationToken('consumer', 'id')).jwtValue, 'jwt');
    assert.equal(
      (await pam.obtainJwtAuthenticationTokenByDerivedShortToken('short')).jwtValue,
      'jwt',
    );
    assert.equal(requests[2]!.headers?.authorization, undefined);
    assert.equal(bearerReads, 2);
    pam.close();
  });
  it('preserves false pagination filters, skips Bearer retrieval for validation, and accepts active=false', async () => {
    const pam = client();
    const page = await pam.listAuthenticationTokens('consumer', 'provider', {
      revoked: false,
      expired: false,
      maxResults: 2,
    });
    assert.equal(page.entities[0]!.revoked, false);
    assert.equal(new URL(requests[0]!.url).searchParams.get('revoked'), 'false');
    assert.equal(await pam.validateAuthenticationToken('token', 'jwt'), false);
    assert.equal(requests[1]!.headers?.authorization, undefined);
    assert.deepEqual(JSON.parse(requests[1]!.body!), { token: 'token', token_type_hint: 'jwt' });
    assert.equal(bearerReads, 1);
    pam.close();
  });
  it('supports revocation and reinstatement for individual tokens and consumers', async () => {
    const pam = client();
    await pam.revokeAuthenticationToken('token', 'jwt');
    await pam.reinstateAuthenticationToken('token');
    await pam.revokeAuthenticationTokenByConsumer('consumer', 'provider');
    await pam.reinstateAuthenticationTokenByConsumer('consumer', 'provider');
    assert.deepEqual(
      requests.map((r) => new URL(r.url).pathname.split('/').pop()),
      ['revoke', 'reinstate', 'revokeByConsumer', 'reinstateByConsumer'],
    );
    assert.deepEqual(JSON.parse(requests[2]!.body!), {
      consumerId: 'consumer',
      credentialProviderIdentifier: 'provider',
    });
    pam.close();
  });
  it('uses the correct role query and rejects new requests after closure', async () => {
    const pam = client();
    await pam.obtainAccessCredential('arn:role/a+b');
    assert.equal(
      new URL(requests[0]!.url).searchParams.get('cloudAccountRoleExternalId'),
      'arn:role/a+b',
    );
    pam.close();
    await assert.rejects(pam.getApiKey('id'));
  });
  it('supplies the assembled User-Agent to a replacement send method', async () => {
    class ReplacementTransport extends DefaultHttpClient {
      override async send(request: HttpRequest) {
        const marker = 'idaas-typescript-pam-client-sdk/';
        assert(request.headers?.['user-agent']?.startsWith(marker));
        assert(request.headers?.['user-agent']?.includes(' idaas-typescript-core-sdk/'));
        assert.equal(request.userAgent, undefined);
        return {
          statusCode: 200,
          headers: {},
          body: '{"cloudAccountRoleAccessCredential":{"alibabaCloudStsToken":{"securityToken":"session"}}}',
        };
      }
    }
    const httpClient = new ReplacementTransport();
    const pam = new IDaaSPamClient({
      developerApiEndpoint: 'https://pam.example',
      idaasInstanceId: 'i',
      credentialProvider: provider,
      httpClient,
    });
    try {
      assert.equal(
        (await pam.obtainAccessCredential('id')).alibabaCloudStsToken?.securityToken,
        'session',
      );
    } finally {
      pam.close();
      httpClient.close();
    }
  });

  it('preserves POP and multi-cloud failures without retrying stateless requests', async () => {
    for (const [statusCode, code] of [
      [200, 401],
      [400, 'Throttling.Api'],
      [500, 'InvalidParameter.OverLimit'],
      [503, 'IAM.0003'],
    ] as const) {
      let calls = 0;
      const pam = new IDaaSPamClient({
        developerApiEndpoint: 'https://pam.example',
        idaasInstanceId: 'i',
        credentialProvider: provider,
        httpClient: {
          async send() {
            calls++;
            return {
              statusCode,
              headers: { 'X-IDaaS-Request-Id': 'reqpre_pam' },
              body: JSON.stringify({ code, message: 'private message' }),
            };
          },
        },
      });
      try {
        await assert.rejects(pam.obtainAccessCredential('role'), (error: unknown) => {
          assert(error instanceof (statusCode >= 500 ? ServerException : ClientException));
          assert.equal(error.errorCode, String(code));
          assert.equal(error.statusCode, statusCode === 200 ? 401 : statusCode);
          assert.equal(error.requestId, 'reqpre_pam');
          assert(!JSON.stringify(error).includes('private message'));
          return true;
        });
        assert.equal(calls, 1);
      } finally {
        pam.close();
      }
    }
  });
  it('preserves bounded PAM STS codes and drops unsafe values and descriptions', async () => {
    for (const [statusCode, upstream, errorCode] of [
      [404, 'cloud_account_role_not_found', 'cloud_account_role_not_found'],
      [403, 'authorization_rule_disallowed', 'authorization_rule_disallowed'],
      [401, 'invalid_access_token', 'invalid_access_token'],
      [403, 'unknown-value-a1c9', 'unknown-value-a1c9'],
      [403, 'free text', 'HTTP_403'],
    ] as const) {
      const pam = new IDaaSPamClient({
        developerApiEndpoint: 'https://pam.example',
        idaasInstanceId: 'i',
        credentialProvider: provider,
        httpClient: {
          async send() {
            return {
              statusCode,
              headers: {},
              body: JSON.stringify({ error: upstream, error_description: 'sample-value-31bd' }),
            };
          },
        },
      });
      try {
        await assert.rejects(pam.obtainAccessCredential('role'), (error: unknown) => {
          assert(error instanceof ClientException);
          assert.equal(error.statusCode, statusCode);
          assert.equal(error.errorCode, errorCode);
          assert(!error.message.includes('sample-value-31bd'));
          return true;
        });
      } finally {
        pam.close();
      }
    }
  });

  it('distinguishes client and server errors without exposing raw credentials', async () => {
    for (const status of [403, 503]) {
      const pam = new IDaaSPamClient({
        developerApiEndpoint: 'https://pam.example',
        idaasInstanceId: 'i',
        credentialProvider: provider,
        httpClient: {
          async send() {
            return {
              statusCode: status,
              headers: {},
              body: '{"error_code":"Denied","error_description":"sensitive-token"}',
            };
          },
        },
      });
      await assert.rejects(pam.getApiKey('id'), (error: unknown) => {
        assert(
          status === 403 ? error instanceof ClientException : error instanceof ServerException,
        );
        assert(!String(error).includes('sensitive-token'));
        return true;
      });
      pam.close();
    }
  });

  it('maps credential endpoint error fields and uses fixed diagnostic messages', async () => {
    for (const [description, expected] of [
      ['Permission check failed.', false],
      ['Authorization: Bearer example', false],
      ['The request was refused for bearer.', false],
    ] as const) {
      const pam = new IDaaSPamClient({
        developerApiEndpoint: 'https://pam.example',
        idaasInstanceId: 'i',
        credentialProvider: provider,
        httpClient: {
          async send() {
            return {
              statusCode: 403,
              headers: {},
              body: JSON.stringify({
                error: 'unauthorized_scope',
                error_description: description,
                request_id: 'offline-request',
              }),
            };
          },
        },
      });
      try {
        await assert.rejects(pam.getApiKey('id'), (error: unknown) => {
          assert(error instanceof ClientException);
          assert.equal(error.statusCode, 403);
          assert.equal(error.errorCode, 'unauthorized_scope');
          assert.equal(error.requestId, 'offline-request');
          assert.equal(error.message.includes(description), expected);
          return true;
        });
      } finally {
        pam.close();
      }
    }
  });
});

describe('Shared cloud expiration rules', () => {
  it('uses the earlier deadline when parent Unix seconds and token ISO expiration both exist', () => {
    const early = Math.floor(Date.now() / 1000) + 1000;
    assert.equal(
      credentialExpiration(
        { accessCredentialExpiresAt: early },
        new Date((early + 100) * 1000).toISOString(),
      ),
      early * 1000,
    );
    const unixSeconds = Math.floor(Date.now() / 1000) + 900;
    assert.equal(credentialExpiration({}, undefined, unixSeconds), unixSeconds * 1000);
    assert.throws(() => credentialExpiration({}, undefined, 0), { errorCode: 'InvalidExpiration' });
    assert.throws(() => credentialExpiration({}, undefined, Infinity), {
      errorCode: 'InvalidExpiration',
    });
    assert.throws(() => credentialExpiration({}, 'bad-date'));
    assert.throws(() => credentialExpiration({ accessCredentialExpiresAt: 1 }));
  });
});
