# IDaaS TypeScript PAM Client SDK

简体中文 | [English](README.md)

通过 IDaaS PAM 获取 API Key、JWT 和云角色凭证，并管理令牌生命周期。

## 环境与安装

支持 Node.js 20、22、24，JavaScript CommonJS/ESM 以及 TypeScript 4.7 及以上版本。本 SDK 用于 Node.js，不用于浏览器。请以 npm registry 中的实际可用版本为准；评估尚未发布的版本时，使用提供的安装包归档。

当前候选版本为尚未发布的 `0.1.2-beta.0`，从 npm 安装 Core，并使用提供的归档安装当前候选版本。

```sh
npm install @cloud-idaas/core-sdk@0.1.2-beta.0 ./cloud-idaas-pam-client-sdk-0.1.2-beta.0.tgz
```

## 使用

通过 CLOUD_IDAAS_CONFIG_PATH 或 ~/.cloud_idaas/client-config.json 配置 Core，提供 HTTPS 的 developerApiEndpoint 及已获 PAM 访问授权的身份，并替换示例标识。 将以下 ESM 示例保存为 `example.mjs`，通过 Node.js 运行。CommonJS 使用相同的具名导出和 `require`，异步调用放在 async 函数中。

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

## 支持的操作

客户端支持获取 API Key、获取和生成 JWT、短令牌交换、令牌查询与校验，以及吊销和恢复操作，也支持按消费方处理令牌。`obtainAccessCredential` 用于获取云角色凭证。

直接调用签名为 `obtainAccessCredential(roleExternalId, adapterComponent?, durationSeconds?)`。第二个参数是 Adapter 的 User-Agent 标识，直接指定时长时传 `undefined`。第三个参数接受 900–43200 的整数秒数，非法值会在发送请求前抛出 `InvalidConfiguration`。目标角色可能限制上限，例如 RAM 角色的 `MaxSessionDuration`。

```javascript
await pam.obtainAccessCredential(roleId); // Use the PAM default.
await pam.obtainAccessCredential(roleId, undefined, 1800); // Request 30 minutes.
```

自定义注入 Adapter 的 `pamClient` 需要将 `obtainAccessCredential(roleId, adapterComponent, durationSeconds)` 的第三个参数传给 PAM，显式设置的有效期才会生效。原有双参数实现继续使用 PAM 默认有效期。

配置 Core 并为身份授予目标角色的访问权限后，从应用项目根目录运行安装包内的 STS 示例，查看凭证到期时间：

```sh
IDAAS_ROLE_EXTERNAL_ID=your-role node node_modules/@cloud-idaas/pam-client-sdk/examples/obtain-sts.mjs
```

`getApiKey()` 返回 API Key 字符串。服务端明确返回空值或返回 OAuth Client 凭据时，此方法返回 `null` 并记录 INFO 日志。请求失败或响应无效时抛出 SDK 异常。不支持 `fetchOAuthAuthenticationToken` 及已废弃的 PAM OAuth 流程；Core 认证不受影响。

使用具有 PAM 访问权限的 Core 提供者。默认提供者申请 `urn:cloud:idaas:pam|.all`，显式传入的提供者优先。`httpConfiguration.userAgent` 可定制 IDaaS 请求标识。

所有请求完成后调用 `close()`；注入的共享提供者和 HTTP 客户端由调用方管理。不要打印返回的凭证或将其写入示例配置。

PAM 请求的默认 User-Agent 包含 PAM 仓库名和版本。通过 Akless 适配器发起的 STS 请求还包含相应适配器的仓库名和版本。

## `0.1.2-beta.0` 错误处理与迁移

从 `@cloud-idaas/core-sdk` 导入 `classifyError(err)`，可识别凭据提供者或缓存包装的 SDK 异常。判断 HTTP 状态时请使用 `statusCode` 或异常类型（4xx 为 `ClientException`，5xx 为 `ServerException`）。`errorCode` 现在保留格式合法的服务端错误码，包括 SDK 未知的码。只有缺失或格式无效时才回退到 `HTTP_<status>`。排查问题时可提供 `requestId`，即使响应体为空或不是 JSON，也可从 `X-IDaaS-Request-Id` 等响应头提取。

POP 返回 HTTP 200，但响应中只有 `code: 401` 等错误信息且缺少预期业务数据时，SDK 会抛出 `ClientException`，其 `statusCode` 为 `401`。

直接调用 `IDaaSPamClient`（包括 `obtainAccessCredential()`）时，每个 PAM 请求只发送一次。HTTP 400 携带 `Throttling.Api` 时，`isThrottling` 和 `isRetryable` 均为 true。客户端不会据此重放操作。应用重试前应先确认该操作能否安全重复。

### 使用 `CachedCloudCredentialProvider` 刷新 STS 凭据

仅缓存提供者安排 STS 重试，每次尝试只调用一次 PAM 接口。同一提供者的并发调用共享一轮 STS 刷新。仅首次获取或硬过期后遇限流时最多重试三次。等待时间取本地随机退避（依次为 150–300、300–600、550–1100 毫秒）与有效 `Retry-After` 的较大值，累计睡眠预算为 2000 毫秒。从首次请求开始另计 3500 毫秒软预算，包含网络耗时与实际等待。若预计等待后预算将耗尽，或唤醒时预算已耗尽，则不再发起重试。已发出的请求超过 3500 毫秒才成功，结果仍可采用。

首次成功缓存凭据之前，获取失败不设本地冷却，仅有效的服务端等待期限会阻止下一次调用发起请求。普通续期失败会保留可用凭据，后台预取期间两种模式均可返回这些凭据。到达必须等待刷新的时间点后，默认的 `LENIENT` 在刷新失败或冷却期间允许回退。若希望此时收到异常，可将 `cache.failureMode` 设为 `STRICT`。两种模式均不返回过期凭据。

续期成功但新凭据的到期时间更早时，两种模式均继续使用仍可交付的原凭据。连续收到此类响应时，刷新间隔依次为 1、2、4、8、10 秒，另加 0–20% 随机抖动，调用方无需睡眠。首次进入必须等待续期的阶段时，可跳过一次预取间隔。写入新凭据或原凭据到期时重置间隔。

续期或过期后刷新失败时，本地冷却基准依次为 1、2、4、8、10 秒，之后维持 10 秒，每次另加 0–20% 随机抖动。限流或 HTTP 503 携带的有效 `Retry-After` 可将下次刷新推迟至多 60 秒，即使凭据过期仍生效。到期时仅清除一次此前的本地冷却。冷却期间仅允许回退或直接报错，不发送新请求。首个不受限的调用可立即刷新，失败后重新从 1 秒开始冷却。成功写入缓存后重置。

请避免在自定义 HTTP 客户端和注入的角色查询中叠加重试，以免放大请求量。

## 传输配置与继承

配置与 Builder 支持 `clientContext`、`transportConfiguration`、`httpConfiguration`。显式传入已初始化 Core 工厂的 `getClientContext()`，可继承该工厂的端点、Provider 和有效代理/TLS/超时。完整独立配置端点、实例及 Provider 时不读取全局工厂。

显式传输快照与原始 HTTP 配置互斥，显式配置优先于继承。继承的外部 HTTP 无法揭示路由时，须提供 `httpClient` 或独立 HTTP 配置，否则报 `PamTransportConfigurationRequired`。覆盖上下文实例时也须显式提供 Provider。代理与默认值规则统一由 Core 解析。错误保留来源类别、错误码及安全 context/cause；PAM 使用固定消息替代服务端自由描述。关闭只取消和释放自有请求/资源，注入资源由调用方管理。

## 示例与支持

[examples](examples) 提供 CommonJS、ESM 和 TypeScript 示例。问题反馈请使用 [GitHub Issues](https://github.com/cloud-idaas/idaas-typescript-pam-client-sdk/issues)，开发说明见源码仓库的[贡献指南](https://github.com/cloud-idaas/idaas-typescript-pam-client-sdk/blob/master/CONTRIBUTING.md)。

## 许可证

[Apache License 2.0](LICENSE)。
