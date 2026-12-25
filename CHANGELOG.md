# Changelog

## 0.1.2-beta.0 (Unreleased)

- Require an explicit route or HTTP client when a supplied client context lacks a transport snapshot.

- Space out refreshes when valid responses repeatedly expire sooner than the cached credential.
- Use Core `0.1.2-beta.0` to preserve service error codes and request IDs. Migrate `HTTP_<status>` comparisons to `statusCode` or Core’s `classifyError(err)`. A POP HTTP 200 response with an embedded 401 and no payload now raises `ClientException` (401).
- Keep direct `IDaaSPamClient` calls single-attempt. Enable up to three shared STS retries only for throttling on first acquisition or after expiry. The 3500 ms retry budget does not cancel in-flight requests.
- Preserve usable credentials after ordinary renewal failures. Apply increasing cooldowns after renewal and post-expiry failures. Set `cache.failureMode` to `STRICT` to surface awaited refresh failures.
- Respect hostname opt-out and User-Agent overrides when a caller supplies a DefaultHttpClient.
- Standardize User-Agent with the initiating SDK first, independent package versions, runtime and OS details, and a 512-byte header budget.
- Sanitize diagnostic labels and fall back safely for invalid overrides; keep shared Core token requests isolated from downstream components.
- Send the IDaaS User-Agent without the official Alibaba Cloud client prefix.

- Refresh locked dependencies and apply the Core dependency-audit policy in CI and release checks.

- Consume Core transport snapshots and explicit factory contexts through PAM and shared builders; preserve classified errors and cancel owned SDK waits.
- Require Core `0.1.2-beta.0` for the new context and transport contracts.

## 0.1.1-beta.0 (Unreleased)

- Use Core SDK 0.1.1-beta.0 and require HTTPS for Developer API endpoints before sending credentials.
- Return `null` when a credential response contains an OAuth client credential and omits the API key. Preserve safe error details from the credential API.

## 0.1.0-beta.5

- Retain the optional STS session duration API from 0.1.0-beta.4.

## 0.1.0-beta.4

- Upgrade the Core SDK dependency to 0.1.0-beta.4.

- Support optional STS session duration in seconds. The third argument to `obtainAccessCredential` sets the duration. Omit it to keep the PAM default.
- Schedule STS refresh from the actual lifetime remaining when PAM responds.

## 0.1.0-beta.3

- Include the PAM repository name and build version in User-Agent headers for PAM requests.
- Use Core SDK 0.1.0-beta.3.

## 0.1.0-beta.2

- Publish a maintenance prerelease with no API changes.

## 0.1.0-beta.1

- Support API keys, JWTs, token lifecycle operations, and cloud role credentials.
- Handle unavailable API keys explicitly and improve response validation and error handling.
- Remove deprecated PAM OAuth operations, including `fetchOAuthAuthenticationToken`.
- Provide CommonJS/ESM packages, TypeScript declarations, and English/Chinese usage documentation.
