import { defaultPolicy, policySchema } from '../../../security-service/src/policy.js';
import { HttpError } from '../../../security-service/src/http.js';

export async function policyStore(db, log) {
  const read = () => db.policy.findUniqueOrThrow({ where: { id: 1 } });
  await db.policy.createMany({ data: [{ id: 1, revision: 0, document: defaultPolicy() }], skipDuplicates: true });
  let current = await read();
  let refreshing = false;
  const poll = setInterval(async () => {
    if (refreshing) return;
    refreshing = true;
    try {
      const next = await read();
      if (next.revision > current.revision) current = next;
    } catch {
      log.warn('Could not refresh the security policy cache');
    } finally {
      refreshing = false;
    }
  }, 2000).unref();
  return {
    get: () => ({ revision: current.revision, policy: current.document }),
    async replace(revision, document, actor) {
      const policy = policySchema.parse(document);
      await db.$transaction(async tx => {
        const { count } = await tx.policy.updateMany({
          where: { id: 1, revision }, data: { revision: { increment: 1 }, document: policy },
        });
        if (!count) throw new HttpError(409, 'Policy changed. Reload before saving.');
        await tx.audit.create({ data: { actor, operation: 'POLICY_UPDATE', resource: String(revision + 1) } });
      });
      current = await read();
      return this.get();
    },
    close: () => clearInterval(poll),
  };
}
