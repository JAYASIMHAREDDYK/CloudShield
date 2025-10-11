import { CloudWatchClient, PutMetricDataCommand } from '@aws-sdk/client-cloudwatch';
import { S3Client, PutObjectCommand } from '@aws-sdk/client-s3';
import { randomUUID } from 'node:crypto';

export function cloudServices(env, db, log) {
  const watch = env.CLOUDWATCH_ENABLED ? new CloudWatchClient({ region: env.AWS_REGION, maxAttempts: 1 }) : null;
  const s3 = env.REPORTS_S3_BUCKET ? new S3Client({ region: env.AWS_REGION, maxAttempts: 2 }) : null;
  let state = watch ? 'Awaiting first publication' : 'Disabled in local mode';
  let active = false;
  const publish = async () => {
    if (!watch || active) return;
    active = true;
    try {
      const period = new Date(Math.floor(Date.now() / 60000) * 60000);
      const base = { occurredAt: { gte: new Date(period.getTime() - 60000), lt: period },
        endpoint: { startsWith: '/app-api/' } };
      const [requests, mitigated] = await Promise.all([
        db.securityEvent.count({ where: base }),
        db.securityEvent.count({ where: { ...base, action: { in: ['BLOCK', 'RATE_LIMIT'] } } }),
      ]);
      await watch.send(new PutMetricDataCommand({
        Namespace: 'CloudShield',
        MetricData: [
          { MetricName: 'CapturedRequests', Unit: 'Count', Value: requests, Timestamp: period },
          { MetricName: 'MitigatedRequests', Unit: 'Count', Value: mitigated, Timestamp: period },
          { MetricName: 'GatewayRSS', Unit: 'Bytes', Value: process.memoryUsage.rss(), Timestamp: period },
        ],
      }), { abortSignal: AbortSignal.timeout(5000) });
      state = 'Published at ' + new Date().toISOString();
    } catch {
      state = 'Last publication failed';
      log.warn('CloudWatch metric publication failed');
    } finally { active = false; }
  };
  const timer = watch ? setInterval(publish, 60000).unref() : null;
  return {
    status: () => ({ cloudWatch: state, s3: s3 ? 'Configured' : 'Disabled' }),
    async archive(content, format) {
      if (!s3) return null;
      const key = 'reports/' + new Date().toISOString().slice(0, 10) + '/' + randomUUID() + '.' + format;
      await s3.send(new PutObjectCommand({
        Bucket: env.REPORTS_S3_BUCKET, Key: key, Body: content, ServerSideEncryption: 'AES256',
        ContentType: format === 'pdf' ? 'application/pdf' : 'text/csv',
      }), { abortSignal: AbortSignal.timeout(8000) });
      return key;
    },
    close: () => { if (timer) clearInterval(timer); watch?.destroy(); s3?.destroy(); },
  };
}
