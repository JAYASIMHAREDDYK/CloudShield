import { Router } from 'express';
import PDFDocument from 'pdfkit';
import { z } from 'zod';
import { validate } from '../../../security-service/src/http.js';
import { summary } from '../services/events.js';
import { windowFor } from './events.js';
import { roles } from './auth.js';

const query = z.strictObject({
  from: z.iso.datetime({ offset: true }).transform(value => new Date(value)).optional(),
  to: z.iso.datetime({ offset: true }).transform(value => new Date(value)).optional(),
});
const format = z.enum(['csv', 'pdf']);
const formatNumber = number => number.toFixed(2);
const labels = {
  total: 'Captured requests', allowed: 'Forwarded / permitted', blocked: 'Blocked',
  suspicious: 'Suspicious', rateLimited: 'Rate limited', authFailures: 'Authentication failures',
  perSecond: 'Average requests / second', averageMs: 'Average latency (ms)', p50Ms: 'P50 latency (ms)',
  p95Ms: 'P95 latency (ms)',
};

function csvCell(value) {
  const raw = String(value);
  const safe = /^[\s]*[=+@-]|^[\t\r\n]/.test(raw) ? "'" + raw : raw;
  return '"' + safe.replaceAll('"', '""') + '"';
}

function rows(data) {
  return Object.entries(labels).map(([field, label]) => [label, formatNumber(data[field])]);
}

function pdf(data) {
  const doc = new PDFDocument({ size: 'A4', margin: 50, info: { Title: 'CloudShield Security Summary' } });
  const buffers = [];
  return new Promise((resolve, reject) => {
    doc.on('data', buffer => buffers.push(buffer));
    doc.on('end', () => resolve(Buffer.concat(buffers)));
    doc.on('error', reject);
    doc.fontSize(26).fillColor('#0d766e').text('CloudShield');
    doc.fontSize(17).fillColor('#172033').moveDown(0.4).text('Security Summary');
    doc.fontSize(9).fillColor('#536079').text(data.from.toISOString() + ' — ' + data.to.toISOString());
    doc.text(data.source).moveDown(1.5);
    doc.fillColor('#172033');
    for (const [label, value] of rows(data)) doc.fontSize(11).text(label + '    ' + value, { lineGap: 6 });
    doc.moveDown().fontSize(14).text('Threat categories').moveDown(0.4);
    if (!data.categories.length) doc.fontSize(11).text('No threat events in this interval.');
    for (const category of data.categories) doc.fontSize(11).text(category.category + '    ' + category.count, { lineGap: 4 });
    doc.end();
  });
}

async function generate(data, extension) {
  if (extension === 'pdf') return pdf(data);
  const csv = [['Metric', 'Value'], ['Start', data.from.toISOString()], ['End', data.to.toISOString()],
    ['Source', data.source], ...rows(data), ...data.categories.map(item => [item.category, item.count])];
  return Buffer.from(csv.map(row => row.map(csvCell).join(',')).join('\r\n') + '\r\n');
}

export function reportRoutes({ db, cloud }) {
  const router = Router({ caseSensitive: true, strict: true });
  const get = (req) => {
    const { from, to } = windowFor(validate(query, req.query), 24);
    return summary(db, from, to);
  };
  router.get('/', async (req, res) => res.json(await get(req)));
  router.get('/download/:format', async (req, res) => {
    const extension = validate(format, req.params.format);
    res.type(extension).attachment('cloudshield-summary.' + extension).send(await generate(await get(req), extension));
  });
  router.post('/archive/:format', roles('ADMIN', 'ANALYST'), async (req, res) => {
    const extension = validate(format, req.params.format);
    if (cloud.status().s3 === 'Disabled') return res.status(409).json({ error: 'S3 report archiving is disabled' });
    const key = await cloud.archive(await generate(await get(req), extension), extension);
    await db.audit.create({ data: { actor: res.locals.user.email, operation: 'ARCHIVE_REPORT', resource: key } });
    res.status(201).json({ key });
  });
  return router;
}
