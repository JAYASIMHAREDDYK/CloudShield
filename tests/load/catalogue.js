import http from 'k6/http';
import { check } from 'k6';

export const options = {
  scenarios: {
    catalogue: { executor: 'constant-arrival-rate', rate: 8, timeUnit: '1s', duration: '12s', preAllocatedVUs: 3, maxVUs: 4 },
  },
  thresholds: { checks: ['rate==1'], http_req_failed: ['rate==0'] },
};

export default function () {
  const res = http.get('http://127.0.0.1:8080/app-api/products?search=USB', {
    headers: { 'User-Agent': 'CloudShield-k6-local' }, timeout: '3s',
  });
  check(res, { 'catalogue accepted': response => response.status === 200 });
}
