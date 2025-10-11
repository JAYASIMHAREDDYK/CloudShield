import cron from 'node-cron';
import nodemailer from 'nodemailer';

export function scheduleAlerts({ db, policies, env, log, publish }) {
  const transporter = nodemailer.createTransport({
    host: env.SMTP_HOST, port: env.SMTP_PORT, secure: env.SMTP_PORT === 465, requireTLS: env.SMTP_STARTTLS,
    auth: env.SMTP_USERNAME ? { user: env.SMTP_USERNAME, pass: env.SMTP_PASSWORD } : undefined,
    connectionTimeout: 3000, greetingTimeout: 3000, socketTimeout: 4000, disableFileAccess: true, disableUrlAccess: true,
  });
  const notify = cron.schedule('*/5 * * * * *', async () => {
    try {
      const p = policies.get().policy;
      const now = new Date();
      const from = new Date(now.getTime() - 120000);
      // Database-side grouping bounds candidate work and coordinates deduplication across replicas.
      const candidates = await db.$queryRaw`
        SELECT max("score") AS score, ip, category,
          (array_agg(id ORDER BY score DESC, "occurredAt" DESC))[1] AS id,
          (array_agg(severity ORDER BY score DESC, "occurredAt" DESC))[1] AS severity,
          (array_agg("occurredAt" ORDER BY score DESC, "occurredAt" DESC))[1] AS "chosenAt"
        FROM "SecurityEvent"
        WHERE "occurredAt" >= ${from} AND endpoint <> '/api/{operations}' AND action <> 'ALLOW'
        GROUP BY ip, category HAVING max(score) >= ${p.notificationScore} OR count(*) >= ${p.repeatedAlerts}
        ORDER BY score DESC LIMIT 25`;
      for (const candidate of candidates) {
        const dedupeKey = [Math.floor(candidate.chosenAt.getTime() / 300000), candidate.ip, candidate.category].join('|');
        const notification = {
          dedupeKey, eventId: candidate.id, severity: candidate.severity,
          message: (candidate.score >= p.notificationScore ? 'Threshold reached: ' : 'Repeated activity: ') + candidate.category,
          delivery: p.emailRecipient ? 'PENDING' : 'IN_APP',
        };
        const inserted = await db.notification.createMany({ data: [notification], skipDuplicates: true });
        if (inserted.count) publish('security:notification', { eventId: notification.eventId });
      }
      if (p.emailRecipient) {
        const pending = await db.notification.findMany({
          where: { delivery: 'PENDING', nextTry: { lte: now } }, orderBy: { nextTry: 'asc' }, take: 8,
        });
        for (const alert of pending) {
          // A lease avoids sending the same alert concurrently from two workers.
          const claimed = await db.notification.updateMany({
            where: { id: alert.id, nextTry: { lte: now }, delivery: 'PENDING' },
            data: { nextTry: new Date(Date.now() + 30000), attempts: { increment: 1 } },
          });
          if (!claimed.count) continue;
          try {
            await transporter.sendMail({ from: env.ALERT_FROM, to: p.emailRecipient,
              subject: 'CloudShield · ' + alert.severity,
              text: alert.message + '\nRequest ID: ' + alert.eventId + '\n' + alert.occurredAt.toISOString() });
            await db.notification.update({ where: { id: alert.id }, data: { delivery: 'SENT' } });
          } catch {
            if (alert.attempts >= 2) {
              await db.notification.update({ where: { id: alert.id }, data: { delivery: 'FAILED' } });
            }
            log.warn({ notificationId: alert.id }, 'SMTP delivery attempt failed');
          }
        }
      }
    } catch { log.error('Notification worker failed'); }
  }, { noOverlap: true });
  const retention = cron.schedule('17 * * * *', async () => {
    try {
      const cutoff = new Date(Date.now() - policies.get().policy.retentionDays * 86400000);
      await db.$transaction([
        db.securityEvent.deleteMany({ where: { occurredAt: { lt: cutoff } } }),
        db.notification.deleteMany({ where: { occurredAt: { lt: cutoff } } }),
      ]);
    } catch { log.error('Event retention worker failed'); }
  }, { noOverlap: true });
  return () => { notify.destroy(); retention.destroy(); transporter.close(); };
}
