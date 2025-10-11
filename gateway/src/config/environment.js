import { z } from 'zod';
import { ipSchema } from '../../../security-service/src/policy.js';

const flag = z.enum(['true', 'false']).default('false').transform(value => value === 'true');
const list = item => z.string().default('').transform(value => value.split(',').map(s => s.trim()).filter(Boolean))
  .pipe(z.array(item).max(16));

export const environment = z.object({
  NODE_ENV: z.enum(['development', 'production', 'test']).default('development'),
  DATABASE_URL: z.url(), REDIS_URL: z.url(), STORE_URL: z.url({ protocol: /^http/ }),
  GATEWAY_JWT_SECRET: z.string().min(32), ADMIN_EMAIL: z.email().default('admin@cloudshield.local'),
  ADMIN_PASSWORD: z.string().min(12).max(128).optional(),
  TRUSTED_PROXIES: list(ipSchema), CORS_ORIGINS: list(z.url({ protocol: /^https?$/ })),
  SMTP_HOST: z.string().default('localhost'), SMTP_PORT: z.coerce.number().int().min(1).max(65535).default(1025),
  SMTP_STARTTLS: flag, SMTP_USERNAME: z.string().default(''), SMTP_PASSWORD: z.string().default(''),
  ALERT_FROM: z.email().default('cloudshield@cloudshield.local'),
  AWS_REGION: z.string().default('us-east-1'), CLOUDWATCH_ENABLED: flag, REPORTS_S3_BUCKET: z.string().default(''),
  OPENAPI_ENABLED: z.enum(['true', 'false']).optional(),
});
