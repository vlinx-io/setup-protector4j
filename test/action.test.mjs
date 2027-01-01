import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';

import { DEFAULT_VERSION, PINNED_RELEASES, resolveArtifactSpec, resolvePlatform } from '../src/catalog.mjs';
import {
  downloadAndVerify,
  executeAction,
  parseCliArgs,
  resolveCacheRoot,
  validateArchiveEntryName,
} from '../src/core.mjs';

function makeTempDir(prefix) {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function sha256Buffer(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function startLocalServer(handler) {
  return new Promise((resolve) => {
    const server = http.createServer(handler);
    server.listen(0, '127.0.0.1', () => {
      const addr = server.address();
      resolve({
        server,
        baseUrl: `http://127.0.0.1:${addr.port}`,
      });
    });
  });
}

test('resolvePlatform maps supported runners and rejects unsupported ones', () => {
  assert.deepEqual(resolvePlatform('linux', 'x64'), {
    id: 'linux-x64',
    kind: 'tar.gz',
    suffix: '.tar.gz',
    cliRelativePath: 'protector4j/p4j',
    binDirRelativePath: 'protector4j',
  });
  assert.equal(resolvePlatform('win32', 'x64').cliRelativePath, 'protector4j/p4j.exe');
  assert.equal(
    resolvePlatform('darwin', 'arm64').cliRelativePath,
    'Protector4J.app/Contents/Resources/protector4j/p4j'
  );
  assert.equal(resolvePlatform('darwin', 'x64').id, 'macos-x64');
  assert.throws(() => resolvePlatform('linux', 'riscv64'), /Unsupported runner platform/);
});

test('resolveArtifactSpec uses pinned 7.0.1 SHA-256 and fails closed on unknown version without sha256', () => {
  const pinned = resolveArtifactSpec({
    version: DEFAULT_VERSION,
    nodePlatform: 'linux',
    nodeArch: 'x64',
  });
  assert.equal(pinned.version, '7.0.1');
  assert.equal(pinned.expectedSha256, PINNED_RELEASES['7.0.1']['linux-x64']);
  assert.equal(
    pinned.downloadUrl,
    'https://dl.protector4j.com/protector4j/releases/protector4j-7.0.1-linux-x64.tar.gz'
  );

  // Unknown version with no sha256 must fail closed
  assert.throws(
    () =>
      resolveArtifactSpec({
        version: '7.9.9',
        nodePlatform: 'linux',
        nodeArch: 'x64',
      }),
    /fail-closed/i
  );

  // Unknown version with malformed sha256 must fail closed
  assert.throws(
    () =>
      resolveArtifactSpec({
        version: '7.9.9',
        sha256: 'not-a-valid-hex-digest',
        nodePlatform: 'linux',
        nodeArch: 'x64',
      }),
    /Invalid sha256/
  );

  // Unknown version with valid 64-hex sha256 succeeds
  const customHash = 'a'.repeat(64);
  const custom = resolveArtifactSpec({
    version: '7.9.9',
    sha256: customHash.toUpperCase(),
    region: 'cn',
    nodePlatform: 'win32',
    nodeArch: 'x64',
  });
  assert.equal(custom.expectedSha256, customHash);
  assert.equal(
    custom.downloadUrl,
    'https://dl.protector4j.cn/protector4j/releases/protector4j-7.9.9-windows-x64.zip'
  );
});

test('validateArchiveEntryName blocks path traversal, absolute paths, and drive letters', () => {
  assert.equal(validateArchiveEntryName('protector4j/p4j'), 'protector4j/p4j');
  assert.throws(() => validateArchiveEntryName('../outside'), /traversal/);
  assert.throws(() => validateArchiveEntryName('protector4j/../../evil'), /traversal/);
  assert.throws(() => validateArchiveEntryName('/etc/passwd'), /absolute path/);
  assert.throws(() => validateArchiveEntryName('C:\\Windows\\evil.exe'), /drive letter/);
  assert.throws(() => validateArchiveEntryName(''), /empty/);
});

test('parseCliArgs handles quoted values without shell expansion', () => {
  assert.deepEqual(
    parseCliArgs(`--protect 'com.example.core.**' --jvm-option "-Xmx2g" --app-id demo`),
    ['--protect', 'com.example.core.**', '--jvm-option', '-Xmx2g', '--app-id', 'demo']
  );
  assert.throws(() => parseCliArgs('--protect "unterminated'), /Unclosed/);
});

test('resolveCacheRoot prefers RUNNER_TOOL_CACHE and never uses /tmp', () => {
  const fromRunner = resolveCacheRoot({ RUNNER_TOOL_CACHE: '/opt/hostedtoolcache' }, 'linux', '/home/ci');
  assert.equal(fromRunner, path.resolve('/opt/hostedtoolcache', 'protector4j'));

  const macFallback = resolveCacheRoot({}, 'darwin', '/Users/dev');
  assert.ok(macFallback.includes('Library/Application Support/Protector4J'));
  assert.ok(!macFallback.startsWith('/tmp'));

  const linuxFallback = resolveCacheRoot({}, 'linux', '/home/dev');
  assert.ok(linuxFallback.includes('.local/share/protector4j'));
});

test('downloadAndVerify retries transient 503, verifies matching SHA-256, and rejects tampered downloads', async () => {
  const payload = Buffer.from('protector4j-verified-payload-bytes');
  const goodHash = sha256Buffer(payload);
  let attempts = 0;

  const { server, baseUrl } = await startLocalServer((req, res) => {
    attempts += 1;
    if (req.url === '/flaky.bin' && attempts === 1) {
      res.writeHead(503);
      res.end('service unavailable');
      return;
    }
    res.writeHead(200, { 'Content-Length': String(payload.length) });
    res.end(payload);
  });

  const tmp = makeTempDir('p4j-action-dl-');
  try {
    const okFile = path.join(tmp, 'ok.bin');
    await downloadAndVerify(`${baseUrl}/flaky.bin`, okFile, goodHash, { retryDelaysMs: [10, 10] });
    assert.equal(attempts, 2);
    assert.deepEqual(fs.readFileSync(okFile), payload);

    const badFile = path.join(tmp, 'bad.bin');
    await assert.rejects(
      () =>
        downloadAndVerify(`${baseUrl}/tampered.bin`, badFile, '0'.repeat(64), {
          retryDelaysMs: [10, 10],
        }),
      /SHA-256 checksum mismatch/
    );
    assert.equal(fs.existsSync(badFile), false);
    assert.equal(fs.existsSync(`${badFile}.part`), false);
  } finally {
    server.close();
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('executeAction downloads tar.gz, verifies hash, populates cache, writes GITHUB_PATH/OUTPUT, and runs task-file without leaking credentials', async () => {
  const workDir = makeTempDir('p4j-action-e2e-');
  const stagingRoot = path.join(workDir, 'staging');
  const p4jDir = path.join(stagingRoot, 'protector4j');
  fs.mkdirSync(p4jDir, { recursive: true });

  const invocationLog = path.join(workDir, 'invocation.txt');
  const mockCli = path.join(p4jDir, 'p4j');
  fs.writeFileSync(
    mockCli,
    [
      '#!/bin/sh',
      `printf 'ARGS=%s\\nHAS_EMAIL=%s\\nHAS_PASS=%s\\n' "$*" "$(test -n "$P4JX_ACCOUNT_EMAIL" && echo yes || echo no)" "$(test -n "$P4JX_ACCOUNT_PASSWORD" && echo yes || echo no)" > "${invocationLog}"`,
      'exit 0',
    ].join('\n'),
    { mode: 0o755 }
  );

  const archivePath = path.join(workDir, 'protector4j-7.0.1-linux-x64.tar.gz');
  const tarRes = spawnSync('tar', ['-czf', archivePath, '-C', stagingRoot, 'protector4j'], {
    encoding: 'utf8',
  });
  assert.equal(tarRes.status, 0, tarRes.stderr || String(tarRes.error || 'tar failed'));

  const archiveBytes = fs.readFileSync(archivePath);
  const archiveHash = sha256Buffer(archiveBytes);
  let requestCount = 0;

  const { server, baseUrl } = await startLocalServer((req, res) => {
    requestCount += 1;
    res.writeHead(200, { 'Content-Length': String(archiveBytes.length) });
    res.end(archiveBytes);
  });

  const logs = [];
  const logger = { log: (msg) => logs.push(msg) };
  const toolCache = path.join(workDir, 'tool-cache');
  const githubPathFile = path.join(workDir, 'github_path');
  const githubOutputFile = path.join(workDir, 'github_output');
  fs.writeFileSync(githubPathFile, '');
  fs.writeFileSync(githubOutputFile, '');

  const env = {
    ...process.env,
    RUNNER_TOOL_CACHE: toolCache,
    GITHUB_PATH: githubPathFile,
    GITHUB_OUTPUT: githubOutputFile,
    P4JX_ACCOUNT_EMAIL: 'release-bot@example.com',
    P4JX_ACCOUNT_PASSWORD: 'super-secret-password-do-not-log',
  };

  try {
    // 1. Cold run: downloads, verifies SHA-256, extracts, and runs task-file
    const first = await executeAction({
      version: '7.0.1',
      sha256: archiveHash,
      taskFile: 'p4j-task.yml',
      args: '--protect-tier native-hybrid',
      workingDirectory: workDir,
      baseUrlOverride: baseUrl,
      nodePlatform: 'linux',
      nodeArch: 'x64',
      env,
      logger,
    });

    assert.equal(requestCount, 1);
    assert.ok(first.cliPath.endsWith(path.join('protector4j', 'p4j')));
    assert.ok(fs.readFileSync(githubPathFile, 'utf8').includes(first.installDir));
    const outputText = fs.readFileSync(githubOutputFile, 'utf8');
    assert.ok(outputText.includes('version=7.0.1'));
    assert.ok(outputText.includes(`cli-path=${first.cliPath}`));

    // Verify task-file invocation inherited credentials without logging secrets
    const invocation = fs.readFileSync(invocationLog, 'utf8');
    assert.ok(invocation.includes('ARGS=--task-file p4j-task.yml --protect-tier native-hybrid'));
    assert.ok(invocation.includes('HAS_EMAIL=yes'));
    assert.ok(invocation.includes('HAS_PASS=yes'));
    assert.equal(logs.join('\n').includes('super-secret-password-do-not-log'), false);
    assert.equal(logs.join('\n').includes('release-bot@example.com'), false);

    // 2. Warm run: hits RUNNER_TOOL_CACHE with zero HTTP requests
    await executeAction({
      version: '7.0.1',
      sha256: archiveHash,
      baseUrlOverride: baseUrl,
      nodePlatform: 'linux',
      nodeArch: 'x64',
      env,
      logger,
    });
    assert.equal(requestCount, 1);
  } finally {
    server.close();
    fs.rmSync(workDir, { recursive: true, force: true });
  }
});
