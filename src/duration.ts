import { ConfigException } from '@cloud-idaas/core-sdk';

export function validateDurationSeconds(value: number | undefined): void {
  if (value !== undefined && (!Number.isInteger(value) || value < 900 || value > 43200))
    throw new ConfigException(
      'durationSeconds must be an integer from 900 to 43200',
      'InvalidConfiguration',
    );
}
