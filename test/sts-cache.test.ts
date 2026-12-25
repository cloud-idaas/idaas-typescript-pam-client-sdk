import { strict as assert } from 'node:assert';
import { ClientException } from '@cloud-idaas/core-sdk';
import { AklessProviderBuilder, CachedCloudCredentialProvider } from '../src';

describe('STS refresh scheduling', () => {
  it('retries only in the STS cache and coalesces callers on throttle', async () => {
    let calls = 0;
    const waits: number[] = [];
    const provider = new CachedCloudCredentialProvider(
      {
        roleExternalId: 'role',
        cache: {
          logger: { info() {}, warn() {}, error() {} },
          random: () => 0,
          sleep: async (ms) => {
            waits.push(ms);
          },
        },
        pamClient: {
          async obtainAccessCredential() {
            if (++calls <= 2) throw new ClientException('rate limit', 'Throttling.Api', 400);
            return { accessCredentialExpiresAt: Date.now() / 1000 + 3600 };
          },
        },
      },
      (result) => ({
        expiration: new Date(result.accessCredentialExpiresAt! * 1000).toISOString(),
      }),
    );
    try {
      await Promise.all(Array.from({ length: 50 }, () => provider.getCredentials()));
      assert.equal(calls, 3);
      assert.deepEqual(waits, [150, 300]);
    } finally {
      provider.close();
    }
  });
  for (const random of [0, 0.5, 1]) {
    it(`uses remaining lifetime after PAM responds with jitter source ${random}`, async () => {
      let now = Date.now();
      const received = now + 30_000;
      const expiresAt = received + 900_000;
      const requests: unknown[][] = [];
      let rejectRefresh!: (error: Error) => void;
      const builder = new AklessProviderBuilder(
        (options) =>
          new CachedCloudCredentialProvider(
            options,
            (result) => ({
              expiration: new Date(result.accessCredentialExpiresAt! * 1000).toISOString(),
            }),
            'idaas-example/1',
          ),
      )
        .roleExternalId('role')
        .cacheOptions({
          clock: () => now,
          monotonicClock: () => now,
          random: () => random,
          logger: { info() {}, warn() {}, error() {} },
        })
        .pamClient({
          async obtainAccessCredential(...args) {
            requests.push(args);
            if (requests.length > 1)
              return new Promise<never>((_, reject) => {
                rejectRefresh = reject;
              });
            now = received;
            return { accessCredentialExpiresAt: expiresAt / 1000 };
          },
        });
      assert.throws(() => builder.durationSeconds(899).build(), {
        errorCode: 'InvalidConfiguration',
      });
      const provider = builder.durationSeconds(1800).build();
      try {
        const old = await provider.getCredentials();
        assert.deepEqual(requests, [['role', 'idaas-example/1', 1800]]);
        now = received + 600_000 - random * 22500 - 1;
        await provider.getCredentials();
        assert.equal(requests.length, 1);
        now++;
        assert.deepEqual(await provider.getCredentials(), old);
        assert.equal(requests.length, 2);
        now = received + 720_000 - random * 22500;
        let delivered = false;
        const pending = provider.getCredentials().then((value) => {
          delivered = true;
          return value;
        });
        await new Promise<void>((resolve) => setImmediate(resolve));
        assert.equal(delivered, false);
        rejectRefresh(new Error('refresh failed'));
        assert.deepEqual(await pending, old);
        now += Math.round(1000 * (1 + random * 0.2)) - 1;
        await provider.getCredentials();
        assert.equal(requests.length, 2);
        now++;
        const retry = provider.getCredentials();
        await new Promise<void>((resolve) => setImmediate(resolve));
        assert.equal(requests.length, 3);
        now = expiresAt;
        rejectRefresh(new Error('refresh failed'));
        await assert.rejects(retry);
      } finally {
        provider.close();
      }
    });
  }
});
