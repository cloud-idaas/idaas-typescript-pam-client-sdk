import { IDaaSCredentialProviderFactory } from '@cloud-idaas/core-sdk';
import { IDaaSPamClient, credentialExpiration } from '@cloud-idaas/pam-client-sdk';

async function main() {
  await IDaaSCredentialProviderFactory.init();
  try {
    const pam = new IDaaSPamClient();
    try {
      const role = process.env.IDAAS_ROLE_EXTERNAL_ID;
      if (!role) throw new Error('Set IDAAS_ROLE_EXTERNAL_ID');
      const sts = await pam.obtainAccessCredential(role, undefined, 1800);
      const token = sts.alibabaCloudStsToken ?? sts.awsStsToken ?? sts.tencentCloudStsToken;
      console.log(
        new Date(
          credentialExpiration(sts, token?.expiration, sts.tencentCloudStsToken?.expiredTime),
        ).toISOString(),
      );
    } finally {
      pam.close();
    }
  } finally {
    await IDaaSCredentialProviderFactory.close();
  }
}
main().catch((error) => {
  console.error(error instanceof Error ? error.message : 'SDK call failed');
  process.exitCode = 1;
});
