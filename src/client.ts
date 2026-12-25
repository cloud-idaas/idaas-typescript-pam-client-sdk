import {
  buildConfiguredUserAgent,
  ConfigException,
  CredentialException,
  DefaultHttpClient,
  type HttpClient,
  type HttpConfiguration,
  type IDaaSCredentialProvider,
  IDaaSCredentialProviderFactory,
  normalizeError,
  resolveTransportConfiguration,
  validateConfig,
  type ClientContext,
  type ResolvedTransportConfiguration,
  type Logger,
  PAM_SCOPE,
  endpointUrl,
  parseJson,
  record,
  required,
} from '@cloud-idaas/core-sdk';
import { SDK_VERSION } from './sdk-version';
import { validateDurationSeconds } from './duration';
import { interruptible } from './cancellation';

const pamComponent = `idaas-typescript-pam-client-sdk/${SDK_VERSION}`;
const obtainCredentialPath = '/credentials/_/actions/obtain';

export interface PamClientOptions {
  clientContext?: ClientContext;
  transportConfiguration?: ResolvedTransportConfiguration;
  developerApiEndpoint?: string;
  idaasInstanceId?: string;
  credentialProvider?: IDaaSCredentialProvider;
  httpClient?: HttpClient;
  httpConfiguration?: HttpConfiguration;
  logger?: Logger;
}
export interface JwtContent {
  jwtValue: string;
  derivedShortToken?: string;
}
export interface AuthenticationToken {
  authenticationTokenId?: string;
  authenticationTokenType?: string;
  consumerId?: string;
  consumerType?: string;
  credentialProviderId?: string;
  revoked?: boolean;
  expirationTime?: number;
  instanceId?: string;
  createTime?: number;
  updateTime?: number;
  creatorId?: string;
  creatorType?: string;
}
export interface JwtTokenResponse extends AuthenticationToken {
  jwtContent: JwtContent;
}
export interface JwtGenerationOptions {
  issuer?: string;
  customClaims?: Record<string, unknown>;
  expiration?: number;
  includeDerivedShortToken?: boolean;
}
export interface TokenListOptions {
  nextToken?: string;
  maxResults?: number;
  revoked?: boolean;
  expired?: boolean;
}
export interface PageableResponse<T> {
  entities: T[];
  nextToken?: string;
  maxResults?: number;
  totalCount?: number;
}
/** Preserves wire fields; cloud SDK naming differences are handled at the adapter boundary. */
export interface CloudAccountRoleAccessCredential {
  accessCredentialExpiresAt?: number;
  alibabaCloudStsToken?: {
    accessKeyId?: string;
    accessKeySecret?: string;
    securityToken?: string;
    expiration?: string;
  };
  awsStsToken?: {
    accessKeyId?: string;
    secretAccessKey?: string;
    sessionToken?: string;
    expiration?: string;
  };
  tencentCloudStsToken?: {
    tmpSecretId?: string;
    tmpSecretKey?: string;
    token?: string;
    expiration?: string;
    expiredTime?: number;
  };
}
export function credentialString(value: unknown, field: string): string {
  if (typeof value !== 'string' || !value.trim())
    throw new CredentialException(`Response is missing ${field}`, 'InvalidCredentialResponse');
  return value;
}
function validateConfigurationObject(value: unknown): void {
  // Do not let Core's localized display labels determine PAM error classification.
  if (!value || typeof value !== 'object' || Array.isArray(value))
    throw new ConfigException('configuration must be an object', 'InvalidResponse');
}
function jwtContent(value: unknown): JwtContent {
  const data = record(value, 'jwtContent');
  const jwtValue = credentialString(data.jwtValue, 'jwtValue');
  if (data.derivedShortToken !== undefined && typeof data.derivedShortToken !== 'string')
    throw new CredentialException(
      'derivedShortToken has an invalid type',
      'InvalidCredentialResponse',
    );
  return {
    jwtValue,
    ...(typeof data.derivedShortToken === 'string'
      ? { derivedShortToken: data.derivedShortToken }
      : {}),
  };
}
function authenticationToken(value: unknown): AuthenticationToken {
  const input = record(value, 'AuthenticationToken');
  const output: AuthenticationToken = {};
  for (const field of [
    'authenticationTokenId',
    'authenticationTokenType',
    'consumerId',
    'consumerType',
    'credentialProviderId',
    'instanceId',
    'creatorId',
    'creatorType',
  ] as const) {
    const item = input[field];
    if (item !== undefined) {
      if (typeof item !== 'string')
        throw new CredentialException(`${field} has an invalid type`, 'InvalidResponse');
      output[field] = item;
    }
  }
  for (const field of ['expirationTime', 'createTime', 'updateTime'] as const) {
    const item = input[field];
    if (item !== undefined) {
      if (typeof item !== 'number' || !Number.isFinite(item))
        throw new CredentialException(`${field} has an invalid type`, 'InvalidResponse');
      output[field] = item;
    }
  }
  if (input.revoked !== undefined) {
    if (typeof input.revoked !== 'boolean')
      throw new CredentialException('revoked has an invalid type', 'InvalidResponse');
    output.revoked = input.revoked;
  }
  return output;
}

/** Copies only validated public wire fields so arbitrary JSON cannot cross the type boundary. */
function cloudAccessCredential(value: unknown): CloudAccountRoleAccessCredential {
  const input = record(value, 'cloudAccountRoleAccessCredential');
  const result: CloudAccountRoleAccessCredential = {};
  if (input.accessCredentialExpiresAt !== undefined) {
    if (
      typeof input.accessCredentialExpiresAt !== 'number' ||
      !Number.isFinite(input.accessCredentialExpiresAt)
    )
      throw new CredentialException(
        'accessCredentialExpiresAt has an invalid type',
        'InvalidCredentialResponse',
      );
    result.accessCredentialExpiresAt = input.accessCredentialExpiresAt;
  }
  const fields = {
    alibabaCloudStsToken: ['accessKeyId', 'accessKeySecret', 'securityToken', 'expiration'],
    awsStsToken: ['accessKeyId', 'secretAccessKey', 'sessionToken', 'expiration'],
    tencentCloudStsToken: ['tmpSecretId', 'tmpSecretKey', 'token', 'expiration'],
  } as const;
  for (const name of Object.keys(fields) as (keyof typeof fields)[]) {
    if (input[name] === undefined) continue;
    const token = record(input[name], name);
    const parsed: Record<string, string> = {};
    for (const field of fields[name]) {
      if (token[field] !== undefined) parsed[field] = credentialString(token[field], field);
    }
    result[name] = parsed;
  }
  if (result.tencentCloudStsToken && input.tencentCloudStsToken !== undefined) {
    const token = record(input.tencentCloudStsToken, 'tencentCloudStsToken');
    if (token.expiredTime !== undefined) {
      if (typeof token.expiredTime !== 'number' || !Number.isFinite(token.expiredTime))
        throw new CredentialException(
          'expiredTime has an invalid type',
          'InvalidCredentialResponse',
        );
      result.tencentCloudStsToken.expiredTime = token.expiredTime;
    }
  }
  if (!result.alibabaCloudStsToken && !result.awsStsToken && !result.tencentCloudStsToken)
    throw new CredentialException(
      'Response is missing cloud credentials',
      'InvalidCredentialResponse',
    );
  return result;
}

/** Injected providers take precedence; only missing providers use the public default factory. */
export class IDaaSPamClient {
  private readonly endpoint: string;
  private readonly instanceId: string;
  private readonly provider: IDaaSCredentialProvider;
  private readonly http: HttpClient;
  private readonly httpConfiguration?: HttpConfiguration;
  private closed = false;
  private readonly stopped = new AbortController();
  /**
   * @param options - Injected endpoints, instance, and provider take precedence; only missing options use the default Core factory.
   * @throws ConfigException - Input is invalid or the required default factory is not initialized.
   * @remarks Construction does not request tokens; close releases owned HTTP resources and leaves injected resources caller-owned.
   */
  constructor(private readonly options: PamClientOptions = {}) {
    this.options = { ...options };
    const context =
      options.clientContext ??
      (!options.developerApiEndpoint || !options.idaasInstanceId || !options.credentialProvider
        ? IDaaSCredentialProviderFactory.getClientContext()
        : undefined);
    const defaults = context?.configuration;
    const endpoint = options.developerApiEndpoint || defaults?.developerApiEndpoint;
    required(endpoint, 'developerApiEndpoint');
    const instance = options.idaasInstanceId || defaults?.idaasInstanceId;
    required(instance, 'idaasInstanceId');
    const url = endpointUrl(endpoint);
    if (url.protocol !== 'https:')
      throw new ConfigException('PAM Developer API endpoint must use HTTPS', 'InvalidEndpoint');
    this.endpoint = url.href.replace(/\/$/, '');
    this.instanceId = instance;
    if (!options.credentialProvider && context && instance !== defaults?.idaasInstanceId)
      throw new ConfigException(
        'An overridden instance requires an explicit credential provider',
        'InvalidCredentialProvider',
      );
    this.provider = options.credentialProvider || {
      async getCredential() {
        return (await context!.getCredentialProvider(PAM_SCOPE)).getCredential();
      },
      async getAccessToken() {
        return (await context!.getCredentialProvider(PAM_SCOPE)).getAccessToken();
      },
    };
    if (typeof this.provider.getAccessToken !== 'function')
      throw new ConfigException(
        'credentialProvider is missing getAccessToken',
        'InvalidCredentialProvider',
      );
    const transport = resolveTransportConfiguration({
      httpConfiguration: options.httpConfiguration,
      transportConfiguration: options.transportConfiguration,
      inherited: context?.transport,
      requireInherited: context != null,
      httpClient: options.httpClient,
    });
    if (defaults?.authnConfiguration.identityType === 'HUMAN')
      validateConfig(
        { ...defaults, httpConfiguration: transport.httpConfiguration },
        { httpClient: options.httpClient },
      );
    if (transport.proxy.mode === 'external' && !options.httpClient)
      throw new ConfigException(
        'Supply an HTTP client or independent HTTP configuration for PAM',
        'PamTransportConfigurationRequired',
      );
    // Preserve a borrowed client's defaults unless the caller supplied User-Agent settings.
    this.httpConfiguration = Object.entries(transport.httpConfiguration).some(
      ([key, value]) => key.startsWith('userAgent') && value !== undefined,
    )
      ? transport.httpConfiguration
      : undefined;
    this.http = options.httpClient || DefaultHttpClient.fromTransportConfiguration(transport);
  }
  private async request(
    path: string,
    method: 'GET' | 'POST',
    body?: Record<string, unknown>,
    query?: Record<string, unknown>,
    authenticated = true,
    adapterComponent?: string,
  ): Promise<Record<string, unknown>> {
    if (this.closed) throw new ConfigException('PAM client is closed', 'Closed');
    try {
      const url = new URL(`${this.endpoint}/v2/${encodeURIComponent(this.instanceId)}${path}`);
      for (const [key, value] of Object.entries(query || {}))
        if (value !== undefined && value !== null) url.searchParams.set(key, String(value));
      const userAgentOptions =
        adapterComponent !== undefined && adapterComponent !== null
          ? { primaryComponent: adapterComponent, additionalComponents: [pamComponent] }
          : { primaryComponent: pamComponent };
      const coreTransport = this.http.send === DefaultHttpClient.prototype.send;
      const headers: Record<string, string> = {};
      if (!coreTransport) {
        headers['user-agent'] = buildConfiguredUserAgent(this.httpConfiguration, userAgentOptions);
      }
      if (authenticated) {
        const token = await interruptible(
          this.provider.getAccessToken(),
          this.stopped.signal,
        ).catch((error) => {
          throw normalizeError(
            error,
            { category: 'unexpected', errorCode: 'PamRequestFailed' },
            { operation: 'token' },
          );
        });
        required(token, 'accessToken');
        headers.authorization = `Bearer ${token}`;
      }
      if (body) headers['content-type'] = 'application/json';
      if (this.closed) throw new ConfigException('PAM client is closed', 'Closed');
      const response = await interruptible(
        this.http.send({
          url: url.href,
          method,
          signal: this.stopped.signal,
          headers,
          ...(coreTransport
            ? { userAgent: { ...userAgentOptions, configuration: this.httpConfiguration } }
            : {}),
          ...(body ? { body: JSON.stringify(body) } : {}),
        }),
        this.stopped.signal,
      );
      if (response.statusCode >= 500 && response.statusCode < 600) {
        try {
          const details = { httpStatus: response.statusCode };
          if (this.options.logger) this.options.logger.error('pam_http_server_error', details);
          else console.error('pam_http_server_error', details);
        } catch {
          /* Log observers must not replace the server error. */
        }
      }
      if (!response.body && response.statusCode >= 200 && response.statusCode < 300) return {};
      return record(parseJson(response));
    } catch (error) {
      throw normalizeError(
        error,
        { category: 'unexpected', errorCode: 'PamRequestFailed' },
        { operation: 'pam' },
      );
    }
  }
  /**
   * @param credentialIdentifier - Server-side credential identifier.
   * @returns The API key, or null with an INFO log for an explicit null or an OAuth client credential.
   * @throws IDaaSException - Arguments, authentication, requests, or responses are invalid; other malformed responses never become null.
   */
  async getApiKey(credentialIdentifier: string): Promise<string | null> {
    required(credentialIdentifier, 'credentialIdentifier');
    const body = await this.request(obtainCredentialPath, 'GET', undefined, {
      credentialIdentifier,
    });
    const content = record(body.credentialContent);
    const oauthOnly =
      content.apiKeyContent === undefined && content.oauthClientContent !== undefined;
    if (oauthOnly) {
      const oauth = record(content.oauthClientContent);
      credentialString(oauth.clientId, 'clientId');
      credentialString(oauth.clientSecret, 'clientSecret');
    }
    if (content.apiKeyContent === null || oauthOnly) {
      try {
        if (this.options.logger)
          this.options.logger.info('pam_api_key', { status: 'not_available' });
        else console.info('pam_api_key', { status: 'not_available' });
      } catch {
        /* Log observers must not change the established result. */
      }
      return null;
    }
    return credentialString(record(content.apiKeyContent).apiKey, 'apiKey');
  }
  /**
   * Requests a server-generated JWT; this SDK does not sign JWTs locally.
   * @param credentialProviderIdentifier - JWT credential provider identifier.
   * @param subject - Token subject.
   * @param audiences - Nonempty collection of target audiences.
   * @param options - Optional claims, issuer, lifetime in seconds, and derived short-token flag.
   * @returns Server-side token description containing jwtContent.
   * @throws IDaaSException - Arguments, authentication, requests, or responses are invalid.
   */
  async generateJwtAuthenticationToken(
    credentialProviderIdentifier: string,
    subject: string,
    audiences: readonly string[],
    options: JwtGenerationOptions = {},
  ): Promise<JwtTokenResponse> {
    validateConfigurationObject(options);
    required(credentialProviderIdentifier, 'credentialProviderIdentifier');
    required(subject, 'subject');
    if (!Array.isArray(audiences) || !audiences.length)
      throw new ConfigException('audiences must not be empty', 'InvalidAudiences');
    for (const audience of audiences) required(audience, 'audience');
    if (options.issuer !== undefined) required(options.issuer, 'issuer');
    if (options.customClaims !== undefined) validateConfigurationObject(options.customClaims);
    if (
      options.includeDerivedShortToken !== undefined &&
      typeof options.includeDerivedShortToken !== 'boolean'
    )
      throw new ConfigException(
        'includeDerivedShortToken must be a boolean',
        'InvalidConfiguration',
      );
    if (
      options.expiration !== undefined &&
      (!Number.isInteger(options.expiration) || options.expiration <= 0)
    )
      throw new ConfigException(
        'expiration must be a positive integer in seconds',
        'InvalidExpiration',
      );
    const body = await this.request('/authenticationTokens/_/actions/generateJwt', 'POST', {
      ...options,
      credentialProviderIdentifier,
      subject,
      audiences,
    });
    return { ...authenticationToken(body), jwtContent: jwtContent(body.jwtContent) };
  }
  /**
   * @param consumerId - Consumer ID.
   * @param authenticationTokenId - Generated token ID.
   * @returns JWT and optional derived short token; request failures reject with SDK exceptions.
   */
  async obtainJwtAuthenticationToken(
    consumerId: string,
    authenticationTokenId: string,
  ): Promise<JwtContent> {
    required(consumerId, 'consumerId');
    required(authenticationTokenId, 'authenticationTokenId');
    return jwtContent(
      (
        await this.request('/authenticationTokens/_/actions/obtainJwt', 'POST', {
          consumerId,
          authenticationTokenId,
        })
      ).jwtContent,
    );
  }
  /**
   * @param derivedShortToken - Server-derived short token.
   * @returns JWT content; this endpoint neither retrieves nor sends a Bearer token.
   * @throws IDaaSException - Input, requests, or responses are invalid.
   */
  async obtainJwtAuthenticationTokenByDerivedShortToken(
    derivedShortToken: string,
  ): Promise<JwtContent> {
    required(derivedShortToken, 'derivedShortToken');
    return jwtContent(
      (
        await this.request(
          '/authenticationTokens/_/actions/obtainJwtByDerivedShortToken',
          'POST',
          { derivedShortToken },
          undefined,
          false,
        )
      ).jwtContent,
    );
  }
  /**
   * @param consumerId - Consumer ID.
   * @param credentialProviderIdentifier - Credential provider identifier.
   * @param options - Pagination and status filters; false values are preserved and omitted nextToken selects the first page.
   * @returns A page snapshot; omitted nextToken marks the end and raw null is normalized to undefined.
   * @throws IDaaSException - Input, authentication, requests, or responses are invalid.
   */
  async listAuthenticationTokens(
    consumerId: string,
    credentialProviderIdentifier: string,
    options: TokenListOptions = {},
  ): Promise<PageableResponse<AuthenticationToken>> {
    validateConfigurationObject(options);
    required(consumerId, 'consumerId');
    required(credentialProviderIdentifier, 'credentialProviderIdentifier');
    if (options.nextToken !== undefined && typeof options.nextToken !== 'string')
      throw new ConfigException('nextToken must be a string', 'InvalidPagination');
    for (const field of ['revoked', 'expired'] as const)
      if (options[field] !== undefined && typeof options[field] !== 'boolean')
        throw new ConfigException(`${field} must be a boolean`, 'InvalidConfiguration');
    if (
      options.maxResults !== undefined &&
      (!Number.isInteger(options.maxResults) || options.maxResults <= 0)
    )
      throw new ConfigException('maxResults must be a positive integer', 'InvalidPagination');
    const body = await this.request('/authenticationTokens', 'GET', undefined, {
      ...options,
      consumerId,
      credentialProviderIdentifier,
    });
    if (!Array.isArray(body.entities))
      throw new CredentialException('Paginated response is missing entities', 'InvalidResponse');
    const result: PageableResponse<AuthenticationToken> = {
      entities: body.entities.map(authenticationToken),
    };
    if (typeof body.nextToken === 'string') {
      if (body.nextToken) result.nextToken = body.nextToken;
    } else if (body.nextToken !== undefined && body.nextToken !== null) {
      throw new CredentialException('nextToken has an invalid type', 'InvalidResponse');
    }
    for (const field of ['maxResults', 'totalCount'] as const) {
      const value = body[field];
      if (value !== undefined) {
        if (typeof value !== 'number' || !Number.isInteger(value) || value < 0)
          throw new CredentialException(`${field} is invalid`, 'InvalidResponse');
        result[field] = value;
      }
    }
    return result;
  }
  /**
   * @param token - Token to validate.
   * @param tokenTypeHint - Optional server-side token type hint.
   * @returns The active status, including valid false; uses no Bearer authentication and rejects errors with SDK exceptions.
   */
  async validateAuthenticationToken(token: string, tokenTypeHint?: string): Promise<boolean> {
    required(token, 'token');
    if (tokenTypeHint !== undefined) required(tokenTypeHint, 'tokenTypeHint');
    const body = await this.request(
      '/authenticationTokens/_/actions/validate',
      'POST',
      { token, token_type_hint: tokenTypeHint },
      undefined,
      false,
    );
    if (typeof body.active !== 'boolean')
      throw new CredentialException('Response is missing active', 'InvalidResponse');
    return body.active;
  }
  /**
   * @param token - Token to revoke.
   * @param tokenTypeHint - Optional token type hint.
   * @throws IDaaSException - The request fails.
   */
  async revokeAuthenticationToken(token: string, tokenTypeHint?: string): Promise<void> {
    required(token, 'token');
    if (tokenTypeHint !== undefined) required(tokenTypeHint, 'tokenTypeHint');
    await this.request('/authenticationTokens/_/actions/revoke', 'POST', {
      token,
      token_type_hint: tokenTypeHint,
    });
  }
  /**
   * @param token - Token to reinstate.
   * @param tokenTypeHint - Optional token type hint.
   * @throws IDaaSException - The request fails.
   */
  async reinstateAuthenticationToken(token: string, tokenTypeHint?: string): Promise<void> {
    required(token, 'token');
    if (tokenTypeHint !== undefined) required(tokenTypeHint, 'tokenTypeHint');
    await this.request('/authenticationTokens/_/actions/reinstate', 'POST', {
      token,
      token_type_hint: tokenTypeHint,
    });
  }
  /**
   * @param consumerId - Consumer ID.
   * @param credentialProviderIdentifier - Credential provider identifier.
   * @returns Resolves when revocation completes; request failures reject with SDK exceptions.
   */
  async revokeAuthenticationTokenByConsumer(
    consumerId: string,
    credentialProviderIdentifier: string,
  ): Promise<void> {
    required(consumerId, 'consumerId');
    required(credentialProviderIdentifier, 'credentialProviderIdentifier');
    await this.request('/authenticationTokens/_/actions/revokeByConsumer', 'POST', {
      consumerId,
      credentialProviderIdentifier,
    });
  }
  /**
   * @param consumerId - Consumer ID.
   * @param credentialProviderIdentifier - Credential provider identifier.
   * @returns Resolves when reinstatement completes; request failures reject with SDK exceptions.
   */
  async reinstateAuthenticationTokenByConsumer(
    consumerId: string,
    credentialProviderIdentifier: string,
  ): Promise<void> {
    required(consumerId, 'consumerId');
    required(credentialProviderIdentifier, 'credentialProviderIdentifier');
    await this.request('/authenticationTokens/_/actions/reinstateByConsumer', 'POST', {
      consumerId,
      credentialProviderIdentifier,
    });
  }
  /**
   * @param roleExternalId - Cloud account role external ID.
   * @param adapterComponent - Optional SDK repository/version for the calling Akless adapter.
   * @param durationSeconds - Optional STS session length in integer seconds (900 to 43200), subject to the role limit.
   * @returns An independent validated wire response; parent expiration uses Unix seconds and cloud expiration uses an ISO string.
   * @throws IDaaSException - Input, authentication, requests, or responses are invalid; this method creates no STS cache.
   */
  async obtainAccessCredential(
    roleExternalId: string,
    adapterComponent?: string,
    durationSeconds?: number,
  ): Promise<CloudAccountRoleAccessCredential> {
    required(roleExternalId, 'roleExternalId');
    if (adapterComponent != null && typeof adapterComponent !== 'string')
      throw new ConfigException(
        'adapterComponent must be a User-Agent string; pass durationSeconds as the third argument',
        'InvalidUserAgent',
      );
    validateDurationSeconds(durationSeconds);
    const body = await this.request(
      '/cloudAccountRoles/_/actions/obtainAccessCredential',
      'GET',
      undefined,
      { cloudAccountRoleExternalId: roleExternalId, durationSeconds },
      true,
      adapterComponent,
    );
    return cloudAccessCredential(body.cloudAccountRoleAccessCredential);
  }
  /** Idempotently releases owned HTTP resources, leaving injected providers, HTTP, and loggers open. */
  close(): void {
    this.closed = true;
    this.stopped.abort();
    if (!this.options.httpClient && this.http instanceof DefaultHttpClient) this.http.close();
  }
  /** @returns A configuration builder without I/O; build and direct construction use the same validation. */
  static builder(): PamClientBuilder {
    return new PamClientBuilder();
  }
}
/** PAM configuration builder; built clients retain snapshots unaffected by later builder changes. */
export class PamClientBuilder {
  private readonly options: PamClientOptions = {};
  clientContext(value: ClientContext): this {
    this.options.clientContext = value;
    return this;
  }
  transportConfiguration(value: ResolvedTransportConfiguration): this {
    this.options.transportConfiguration = value;
    return this;
  }
  httpConfiguration(value: HttpConfiguration): this {
    this.options.httpConfiguration = value;
    return this;
  }
  /**
   * @param value - HTTPS endpoint; defaults to HTTPS when no scheme is provided.
   * @returns This builder.
   */
  developerApiEndpoint(value: string): this {
    this.options.developerApiEndpoint = value;
    return this;
  }
  /**
   * @param value - IDaaS instance ID.
   * @returns This builder.
   */
  idaasInstanceId(value: string): this {
    this.options.idaasInstanceId = value;
    return this;
  }
  /**
   * @param value - Caller-owned PAM scope provider, taking precedence over the default factory.
   * @returns This builder.
   */
  credentialProvider(value: IDaaSCredentialProvider): this {
    this.options.credentialProvider = value;
    return this;
  }
  /**
   * @param value - Shared HTTP client with a caller-managed lifecycle.
   * @returns This builder.
   */
  httpClient(value: HttpClient): this {
    this.options.httpClient = value;
    return this;
  }
  /**
   * @returns A client that has not requested credentials.
   * @throws ConfigException - The configuration is invalid or the default factory is unavailable.
   */
  build(): IDaaSPamClient {
    return new IDaaSPamClient(this.options);
  }
}
