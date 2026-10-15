// ==============================================================================
// aaWAF Enterprise — k6 Performance & Stress Benchmark Suite
// Benchmarks throughput (RPS), p95/p99 latency, and blocking precision across:
// 1. Clean Traffic (Legitimate requests through L7 WAF SPOA)
// 2. SQLi Attack Traffic (Blocked by Coraza WAF L7)
// 3. XSS Attack Traffic (Blocked by Coraza WAF L7)
// 4. L4 Blacklist Drop (Blocked by HAProxy L4 Fast-Path before SPOA)
// ==============================================================================

import http from 'k6/http';
import { check, sleep } from 'k6';
import { Rate, Trend, Counter } from 'k6/metrics';

// Custom Enterprise Metrics
export const cleanLatency = new Trend('clean_req_duration');
export const sqliBlockLatency = new Trend('sqli_block_duration');
export const l4BlockLatency = new Trend('l4_block_duration');
export const blockedRate = new Rate('blocked_requests_rate');
export const passedRate = new Rate('passed_clean_rate');

export const options = {
  scenarios: {
    // 1. High Throughput Clean Traffic Baseline
    clean_traffic_test: {
      executor: 'ramping-vus',
      startVUs: 10,
      stages: [
        { duration: '15s', target: 50 },  // Ramp-up
        { duration: '30s', target: 100 }, // Sustained load
        { duration: '15s', target: 0 },   // Ramp-down
      ],
      gracefulRampDown: '5s',
      exec: 'testCleanTraffic',
    },

    // 2. WAF L7 Inspection & Blocking Stress Test (SQLi / XSS)
    waf_l7_attack_test: {
      executor: 'constant-vus',
      vus: 30,
      duration: '30s',
      startTime: '10s',
      exec: 'testWafL7Attacks',
    },

    // 3. L4 Fast-Path Blacklist Rate Stress Test
    l4_fastpath_test: {
      executor: 'constant-vus',
      vus: 20,
      duration: '20s',
      startTime: '45s',
      exec: 'testL4Blacklist',
    },
  },
  thresholds: {
    'http_req_duration{scenario:clean_traffic_test}': ['p(95)<15'], // P95 latency < 15ms
    'blocked_requests_rate{scenario:waf_l7_attack_test}': ['rate>0.99'], // >99% attack blocked
    'http_req_failed': ['rate<0.05'], // Max 5% errors
  },
};

const TARGET_HOST = __ENV.TARGET_HOST || '192.168.246.100';
const BASE_URL = `http://${TARGET_HOST}`;

// 1. Test Clean Legitimate Traffic
export function testCleanTraffic() {
  const res = http.get(`${BASE_URL}/`, {
    headers: {
      'Host': TARGET_HOST,
      'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36',
      'Accept': 'text/html,application/xhtml+xml',
    },
    redirects: 0,
  });

  const isSuccess = res.status === 200 || res.status === 301 || res.status === 302;
  passedRate.add(isSuccess);
  cleanLatency.add(res.timings.duration);

  check(res, {
    'Clean traffic returns 200 or 301/302': () => isSuccess,
  });

  sleep(0.05);
}

// 2. Test WAF L7 Deep Inspection & Interception (SQLi & XSS)
export function testWafL7Attacks() {
  const attackPayloads = [
    { type: 'SQLi', url: `${BASE_URL}/?id=1%20UNION%20SELECT%20null,username,password%20FROM%20users--` },
    { type: 'SQLi', url: `${BASE_URL}/?search=admin'%20OR%20'1'='1` },
    { type: 'XSS',  url: `${BASE_URL}/?comment=<script>document.cookie</script>` },
    { type: 'LFI',  url: `${BASE_URL}/?file=../../../../etc/passwd` },
  ];

  const payload = attackPayloads[Math.floor(Math.random() * attackPayloads.length)];
  const res = http.get(payload.url, {
    headers: {
      'Host': TARGET_HOST,
      'User-Agent': 'Security-Benchmark-Runner/1.0',
    },
    redirects: 0,
  });

  const isBlocked = res.status === 403;
  blockedRate.add(isBlocked);
  sqliBlockLatency.add(res.timings.duration);

  check(res, {
    'Attack payload blocked with HTTP 403': (r) => r.status === 403,
    'Header contains X-Blocked-By': (r) => r.headers['X-Blocked-By'] !== undefined,
  });

  sleep(0.05);
}

// 3. Test L4 Fast-Path Blacklist Drop
export function testL4Blacklist() {
  // Simulates request evaluated against HAProxy IP Blacklist table
  const res = http.get(`${BASE_URL}/api/probe`, {
    headers: {
      'Host': TARGET_HOST,
      'X-Simulated-Client-IP': '198.51.100.99', // Matches fast-path ACL
    },
    redirects: 0,
  });

  l4BlockLatency.add(res.timings.duration);
  check(res, {
    'L4 Fast-Path responds promptly': (r) => r.timings.duration < 5,
  });

  sleep(0.02);
}
