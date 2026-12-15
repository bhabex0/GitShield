const assert = require('node:assert/strict');
const http = require('node:http');

const values = {};
globalThis.chrome = {
  runtime: { lastError: null },
  storage: {
    local: {
      get(_keys, callback) {
        callback({ ...values });
      },
      set(update, callback) {
        Object.assign(values, update);
        callback();
      },
    },
  },
};
require('../shared.js');

const requests = [];
const server = http.createServer((request, response) => {
  let body = '';
  request.setEncoding('utf8');
  request.on('data', (chunk) => {
    body += chunk;
  });
  request.on('end', () => {
    const payload = JSON.parse(body);
    requests.push({
      method: request.method,
      url: request.url,
      authorization: request.headers.authorization,
      payload,
    });
    if (payload.content === 'HTTP_ERROR') {
      response.writeHead(422, { 'Content-Type': 'application/json' });
      response.end(JSON.stringify({ detail: 'Invalid test content' }));
      return;
    }
    response.writeHead(200, { 'Content-Type': 'application/json' });
    response.end(JSON.stringify({
      allowed: false,
      blocked: true,
      message: 'Push blocked by local test',
      findings: [{
        rule_name: '<img src=x onerror=alert(1)>',
        severity: 'critical',
        evidence_redacted: '<script>alert(1)</script>',
      }],
    }));
  });
});

async function run() {
  await new Promise((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  const baseUrl = `http://127.0.0.1:${address.port}`;
  await globalThis.GitShield.saveSettings({ apiBaseUrl: `${baseUrl}/`, token: 'local-test-token' });

  const scan = await globalThis.GitShield.scanFile({
    content: 'file contents',
    filePath: 'src/example.txt',
    fileUrl: 'https://github.com/example/repository/blob/main/src/example.txt',
  });
  assert.equal(requests.length, 1);
  assert.equal(requests[0].method, 'POST');
  assert.equal(requests[0].url, '/api/push-protection/scan');
  assert.equal(requests[0].authorization, 'Bearer local-test-token');
  assert.deepEqual(requests[0].payload, { content: 'file contents', file_path: 'src/example.txt' });
  assert.equal(scan.blocked, true);
  assert.equal(scan.findings.length, 1);
  assert.equal((await globalThis.GitShield.getLastScan()).filePath, 'src/example.txt');

  await assert.rejects(
    globalThis.GitShield.scanFile({ content: 'HTTP_ERROR', filePath: 'failure.txt' }),
    /HTTP 422\): Invalid test content/,
  );

  await globalThis.GitShield.saveSettings({ apiBaseUrl: baseUrl, token: '' });
  await assert.rejects(
    globalThis.GitShield.scanFile({ content: 'file contents', filePath: 'missing-token.txt' }),
    /analyst token/,
  );
  assert.equal(requests.length, 2, 'A missing token must not send a request');
  assert.throws(() => globalThis.GitShield.normalizeBaseUrl('file:///tmp/dashboard'), /HTTP or HTTPS/);
  console.log('API payload, response handling, persistence, and configuration tests passed.');
}

run()
  .catch((error) => {
    console.error(error);
    process.exitCode = 1;
  })
  .finally(() => server.close());
