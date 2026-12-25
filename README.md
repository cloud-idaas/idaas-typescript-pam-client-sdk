# IDaaS TypeScript PAM Client SDK

[Simplified Chinese](README_zh.md) | English

Access API keys, JWT credentials, token lifecycle operations, and cloud role credentials through IDaaS PAM.

## Requirements and installation

Supports Node.js 20, 22, and 24, JavaScript CommonJS/ESM, and TypeScript 4.7 or later. This is a Node.js SDK, not a browser SDK. Check your registry for available beta versions; use a provided package archive when evaluating an unreleased version.

The current unreleased candidate is `0.1.2-beta.0`. Install Core from npm alongside the supplied archive:

```sh
npm install @cloud-idaas/core-sdk@0.1.2-beta.0 ./cloud-idaas-pam-client-sdk-0.1.2-beta.0.tgz
```

## Usage

Configure Core using CLOUD_IDAAS_CONFIG_PATH or ~/.cloud_idaas/client-config.json. Provide an HTTPS developerApiEndpoint and an identity authorized for PAM access. Replace example identifiers with your settings. Save the following ESM example as `example.mjs` and run it with Node.js. CommonJS uses the same named exports through `require`; asynchronous calls belong inside an async function.

```javascript
import { IDaaSCredentialProviderFactory } from '@cloud-idaas/core-sdk';
import { IDaaSPamClient } from '@cloud-idaas/pam-client-sdk';

await IDaaSCredentialProviderFactory.init();
try {
  const provider = await IDaaSCredentialProviderFactory.getIDaaSCredentialProvider(
    'urn:cloud:idaas:pam|.all',
  );
  const pam = new IDaaSPamClient({
    clientContext: IDaaSCredentialProviderFactory.getClientContext(),
    credentialProvider: provider,
  });
  try {
    const apiKey = await pam.getApiKey('credential-identifier');
    if (apiKey === null) {
      // Handle the server's explicit "API key unavailable" result.
    } else {
      // Use apiKey with the intended service; never print credentials.
    }
  } finally {
    pam.close();
  }
} finally {
  await IDaaSCredentialProviderFactory.close();
}
```

## Supported operations

The client supports API key retrieval, JWT retrieval/generation, short-token exchange, token listing/validation, and revoke/reinstate operations, including operations by consumer. `obtainAccessCredential` obtains cloud role credentials.

The direct signature is `obtainAccessCredential(roleExternalId, adapterComponent?, durationSeconds?)`. The second argument identifies the adapter in the User-Agent. Pass `undefined` there to specify a duration directly. The third argument accepts integer seconds from 900 to 43200. Invalid durations raise `InvalidConfiguration` before sending a request. The target role can impose a lower maximum, such as a RAM role’s `MaxSessionDuration`.

```javascript
await pam.obtainAccessCredential(roleId); // Use the PAM default.
await pam.obtainAccessCredential(roleId, undefined, 1800); // Request 30 minutes.
```

A custom `pamClient` supplied to an adapter must forward the third argument of `obtainAccessCredential(roleId, adapterComponent, durationSeconds)` to PAM to honor an explicit duration. Existing two-argument implementations continue to use the PAM default.

After configuring Core and granting access to the role, run the packaged STS example from your application's root directory to print the credential expiration:

```sh
IDAAS_ROLE_EXTERNAL_ID=your-role node node_modules/@cloud-idaas/pam-client-sdk/examples/obtain-sts.mjs
```

`getApiKey()` returns the API key as a string. An explicit empty result or an OAuth client credential returns `null` and logs an INFO event. Failed requests and invalid responses raise SDK errors. `fetchOAuthAuthenticationToken` and the deprecated PAM OAuth flows are not supported; Core authentication remains available.

Use an authorized Core provider for PAM access. The default provider requests `urn:cloud:idaas:pam|.all`; an explicitly supplied provider takes precedence. `httpConfiguration.userAgent` customizes IDaaS request identification.

Call `close()` after all requests finish. Injected shared providers and HTTP clients remain caller-owned. Never print or persist returned credentials in example configuration.

PAM requests include the PAM repository name and version in the default User-Agent. STS requests initiated by an Akless adapter also include that adapter’s repository name and version.

## Error handling in `0.1.2-beta.0`

Use `classifyError(err)` from `@cloud-idaas/core-sdk` to inspect SDK errors, including errors wrapped by a credential provider or cache. Use `statusCode` or the HTTP exception type for status checks (4xx `ClientException`, 5xx `ServerException`). The `errorCode` field now preserves valid service codes, including unfamiliar ones. `HTTP_<status>` is a fallback for missing or invalid codes. For troubleshooting, `requestId` can come from a response header such as `X-IDaaS-Request-Id` even when the body is empty or non-JSON.

A POP HTTP 200 response with `code: 401` and no expected payload raises `ClientException` with `statusCode: 401`.

Direct `IDaaSPamClient` calls, including `obtainAccessCredential()`, send each PAM request once. HTTP 400 with `Throttling.Api` sets `isThrottling` and `isRetryable` to true. These flags do not cause the client to replay an operation. Check whether an operation is safe to repeat before retrying it.

### STS refresh with `CachedCloudCredentialProvider`

Only the cached provider schedules STS retries. Each attempt makes one direct PAM call. Concurrent calls to the same provider share one STS refresh. The provider retries at most three times, only for throttling on first acquisition or after expiry. Each delay uses the longer of the local jittered wait (150–300, 300–600, then 550–1100 ms) and a valid `Retry-After`. The sleep budget is 2000 ms in total. A separate 3500 ms soft budget starts at the first attempt and includes network time and actual waits. The provider skips the retry if the planned wait would exhaust the budget or if the budget is exhausted on waking. An in-flight request can succeed after 3500 ms.

Until a credential has been cached successfully, only a valid server delay can block a new attempt after failure. Ordinary renewal failures preserve usable credentials. Both modes can return them during background prefetch. Once a refresh must be awaited, the default `LENIENT` allows fallback on failure or during cooldown. Set `cache.failureMode` to `STRICT` to receive the error instead. Neither mode returns expired credentials.

If renewal succeeds with a valid credential that expires sooner, both modes keep serving the eligible original credential. Repeated results of this kind space refreshes by 1, 2, 4, 8 and then 10 seconds plus 0–20% jitter, without sleeping. The first call that must await renewal can bypass this prefetch interval once. A cache update or hard expiry resets the interval.

After each failed renewal or post-expiry refresh, the local cooldown grows from 1 to 2, 4, 8 and finally 10 seconds, plus 0–20% jitter. A valid `Retry-After` on throttling or HTTP 503 can delay the next refresh for up to 60 seconds, even across expiry. Expiry clears the previous local cooldown once. During cooldown, calls use an allowed fallback or fail without sending another request. The first eligible call can refresh immediately. If it fails, cooldown starts at 1 second again. A successful cache update resets the delay.

Keep retries out of custom HTTP clients and injected role queries to avoid multiplying requests.

## Transport configuration and inheritance

Options and builders accept `clientContext`, `transportConfiguration`, and `httpConfiguration`. Capture an initialized Core factory's `getClientContext()` and pass it explicitly to retain that factory's endpoints, provider and effective proxy/TLS/timeouts. Fully specified standalone endpoint, instance and provider do not consult the global factory.

Explicit transport snapshots and raw HTTP configuration are mutually exclusive. Explicit configuration overrides inherited transport. An inherited external HTTP client cannot reveal its route: provide `httpClient` or independent HTTP configuration, otherwise construction fails with `PamTransportConfigurationRequired`. Overriding the context's instance also requires an explicit provider. All proxy/default rules are resolved by Core. Errors preserve their source category, code and safe context/cause; PAM uses fixed messages instead of server-provided descriptions. Close releases owned requests and resources while leaving injected sources open.

## Examples and support

See [examples](examples) for CommonJS, ESM, and TypeScript samples. Report issues through [GitHub Issues](https://github.com/cloud-idaas/idaas-typescript-pam-client-sdk/issues). Development instructions are in the repository's [contribution guide](https://github.com/cloud-idaas/idaas-typescript-pam-client-sdk/blob/master/CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE).
