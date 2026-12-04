# Changelog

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
