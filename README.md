# IDaaS TypeScript PAM Client SDK

[Simplified Chinese](README_zh.md) | English

Access API keys, JWT credentials, token lifecycle operations, and cloud role credentials through IDaaS PAM.

## Requirements and installation

Supports Node.js 20, 22, and 24, JavaScript CommonJS/ESM, and TypeScript 4.7 or later. This is a Node.js SDK, not a browser SDK. Check your registry for available beta versions; use a provided package archive when evaluating an unreleased version.

```sh
npm install @cloud-idaas/core-sdk@0.1.1-beta.0 @cloud-idaas/pam-client-sdk@0.1.1-beta.0
```

## Usage

A custom `pamClient` supplied to an adapter must forward the third argument of `obtainAccessCredential(roleId, adapterComponent, durationSeconds)` to PAM to honor an explicit duration. Existing two-argument implementations continue to use the PAM default.

To exchange a role for STS credentials and print the expiration, run `IDAAS_ROLE_EXTERNAL_ID=your-role node examples/obtain-sts.mjs`.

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
    developerApiEndpoint: 'https://developer-api.example.com',
    idaasInstanceId: 'instance-id',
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

`getApiKey()` returns the API key as a string. An explicit empty result or an OAuth client credential returns `null` and logs an INFO event. Failed requests and invalid responses raise SDK errors. `fetchOAuthAuthenticationToken` and the deprecated PAM OAuth flows are not supported; Core authentication remains available.

Use an authorized Core provider for PAM access. The default provider requests `urn:cloud:idaas:pam|.all`; an explicitly supplied provider takes precedence. `httpConfiguration.userAgent` customizes IDaaS request identification.

Call `close()` after all requests finish. Injected shared providers and HTTP clients remain caller-owned. Never print or persist returned credentials in example configuration.

PAM requests include the PAM repository name and version in the default User-Agent. STS requests initiated by an Akless adapter also include that adapter’s repository name and version.

## Examples and support

See [examples](examples) for CommonJS, ESM, and TypeScript samples. Report issues through [GitHub Issues](https://github.com/cloud-idaas/idaas-typescript-pam-client-sdk/issues). Development instructions are in the repository's [contribution guide](https://github.com/cloud-idaas/idaas-typescript-pam-client-sdk/blob/master/CONTRIBUTING.md).

## License

[Apache License 2.0](LICENSE).
