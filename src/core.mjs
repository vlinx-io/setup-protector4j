import { createHash } from 'node:crypto';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import path from 'node:path';
import { resolveArtifactSpec } from './catalog.mjs';

const MAX_DOWNLOAD_ATTEMPTS = 3;
const RETRY_BACKOFF_MS = [1000, 2000];
const MAX_REDIRECTS = 5;

/**
 * Resolve a persistent non-temp cache root.
 * Uses RUNNER_TOOL_CACHE when running on GitHub Actions; otherwise falls back to
 * the OS user application data directory (never /tmp or /var/tmp).
 */
export function resolveCacheRoot(env = process.env, platform = process.platform, homeDir = os.homedir()) {
  const runnerToolCache = (env.RUNNER_TOOL_CACHE || '').trim();
  if (runnerToolCache) {
    return path.resolve(runnerToolCache, 'protector4j');
  }
  if (platform === 'darwin') {
    return path.join(homeDir, 'Library', 'Application Support', 'Protector4J', 'action-cache');
  }
  if (platform === 'win32') {
    const localAppData = (env.LOCALAPPDATA || '').trim() || path.join(homeDir, 'AppData', 'Local');
    return path.join(localAppData, 'Protector4J', 'action-cache');
  }
  const xdgData = (env.XDG_DATA_HOME || '').trim() || path.join(homeDir, '.local', 'share');
  return path.join(xdgData, 'protector4j', 'action-cache');
}

/**
 * Compute lowercase hex SHA-256 digest of a file.
 */
export async function computeSha256(filePath) {
  return new Promise((resolve, reject) => {
    const hash = createHash('sha256');
    const stream = fs.createReadStream(filePath);
    stream.on('data', (chunk) => hash.update(chunk));
    stream.on('error', reject);
    stream.on('end', () => resolve(hash.digest('hex')));
  });
}

/**
 * Validate archive member paths against traversal attacks before extraction.
 */
export function validateArchiveEntryName(entryName) {
  const normalized = String(entryName || '').replace(/\\/g, '/');
  if (!normalized) {
    throw new Error('Archive contains an empty entry name.');
  }
  if (normalized.startsWith('/')) {
    throw new Error(`Archive entry uses an absolute path: ${entryName}`);
  }
  if (/^[a-zA-Z]:/.test(normalized)) {
    throw new Error(`Archive entry contains a drive letter: ${entryName}`);
  }
  const segments = normalized.split('/');
  if (segments.includes('..')) {
    throw new Error(`Archive entry attempts path traversal: ${entryName}`);
  }
  return normalized;
}

/**
 * Tokenize an optional CLI args string supporting single and double quotes,
 * without invoking a shell.
 */
export function parseCliArgs(input) {
  const text = String(input || '').trim();
  if (!text) {
    return [];
  }
  const tokens = [];
  let current = '';
  let quote = null;
  let escaping = false;

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (escaping) {
      current += ch;
      escaping = false;
      continue;
    }
    if (ch === '\\' && quote !== "'") {
      escaping = true;
      continue;
    }
    if (quote) {
      if (ch === quote) {
        quote = null;
      } else {
        current += ch;
      }
      continue;
    }
    if (ch === '"' || ch === "'") {
      quote = ch;
      continue;
    }
    if (/\s/.test(ch)) {
      if (current.length > 0) {
        tokens.push(current);
        current = '';
      }
      continue;
    }
    current += ch;
  }
  if (escaping) {
    throw new Error('Trailing backslash in args input.');
  }
  if (quote) {
    throw new Error(`Unclosed ${quote} quote in args input.`);
  }
  if (current.length > 0) {
    tokens.push(current);
  }
  return tokens;
}

function downloadOnce(urlString, destinationPath, redirectCount = 0) {
  return new Promise((resolve, reject) => {
    const parsedUrl = new URL(urlString);
    const transport = parsedUrl.protocol === 'http:' ? http : https;
    const req = transport.get(parsedUrl, (res) => {
      const status = res.statusCode || 0;
      if (status >= 300 && status < 400 && res.headers.location) {
        res.resume();
        if (redirectCount >= MAX_REDIRECTS) {
          reject(new Error(`Too many HTTP redirects while downloading ${urlString}`));
          return;
        }
        const nextUrl = new URL(res.headers.location, parsedUrl).toString();
        downloadOnce(nextUrl, destinationPath, redirectCount + 1).then(resolve, reject);
        return;
      }
      if (status !== 200) {
        res.resume();
        const err = new Error(`HTTP ${status} while downloading ${urlString}`);
        err.statusCode = status;
        err.retryable = status === 408 || status === 425 || status === 429 || status >= 500;
        reject(err);
        return;
      }
      fs.mkdirSync(path.dirname(destinationPath), { recursive: true });
      const out = fs.createWriteStream(destinationPath);
      res.pipe(out);
      out.on('finish', () => out.close(() => resolve()));
      out.on('error', (err) => {
        fs.rmSync(destinationPath, { force: true });
        reject(err);
      });
      res.on('error', (err) => {
        out.destroy();
        fs.rmSync(destinationPath, { force: true });
        reject(err);
      });
    });
    req.setTimeout(120_000, () => {
      req.destroy(Object.assign(new Error(`Download timed out for ${urlString}`), { retryable: true }));
    });
    req.on('error', (err) => {
      err.retryable = err.retryable !== false;
      reject(err);
    });
  });
}

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

/**
 * Download archive with retries and mandatory SHA-256 verification.
 * Any mismatched file is deleted immediately and never retried.
 */
export async function downloadAndVerify(urlString, destinationPath, expectedSha256, { retryDelaysMs = RETRY_BACKOFF_MS } = {}) {
  const normalizedExpected = expectedSha256.toLowerCase();
  if (fs.existsSync(destinationPath)) {
    const existingHash = await computeSha256(destinationPath);
    if (existingHash === normalizedExpected) {
      return destinationPath;
    }
    fs.rmSync(destinationPath, { force: true });
  }

  const partPath = `${destinationPath}.part`;
  let lastError = null;
  for (let attempt = 0; attempt < MAX_DOWNLOAD_ATTEMPTS; attempt += 1) {
    if (attempt > 0) {
      const delay = retryDelaysMs[Math.min(attempt - 1, retryDelaysMs.length - 1)] ?? 0;
      if (delay > 0) {
        await sleep(delay);
      }
    }
    try {
      fs.rmSync(partPath, { force: true });
      await downloadOnce(urlString, partPath);
      const actualHash = await computeSha256(partPath);
      if (actualHash !== normalizedExpected) {
        fs.rmSync(partPath, { force: true });
        const mismatch = new Error(
          `SHA-256 checksum mismatch for ${urlString}: expected ${normalizedExpected}, got ${actualHash}.`
        );
        mismatch.retryable = false;
        throw mismatch;
      }
      fs.renameSync(partPath, destinationPath);
      return destinationPath;
    } catch (err) {
      fs.rmSync(partPath, { force: true });
      if (err.retryable === false) {
        throw err;
      }
      lastError = err;
    }
  }
  throw lastError || new Error(`Failed to download ${urlString}`);
}

function runSubprocess(command, args, options = {}) {
  const result = spawnSync(command, args, {
    encoding: 'utf8',
    shell: false,
    ...options,
  });
  if (result.error) {
    throw result.error;
  }
  if (result.status !== 0) {
    const details = [result.stdout, result.stderr].filter(Boolean).join('\n').trim();
    throw new Error(`Command failed (${result.status}): ${command} ${args.join(' ')}${details ? `\n${details}` : ''}`);
  }
  return result;
}

/**
 * Extract verified archive into destination directory with traversal protection.
 */
export function extractVerifiedArchive(archivePath, destDir, kind, cacheRoot) {
  fs.mkdirSync(destDir, { recursive: true });

  if (kind === 'tar.gz') {
    const listing = runSubprocess('tar', ['-tzf', archivePath]);
    const entries = listing.stdout.split(/\r?\n/).filter((line) => line.length > 0);
    for (const entry of entries) {
      validateArchiveEntryName(entry);
    }
    runSubprocess('tar', ['-xzf', archivePath, '-C', destDir]);
    return;
  }

  if (kind === 'zip') {
    if (process.platform === 'win32') {
      const psScript = [
        'Add-Type -AssemblyName System.IO.Compression.FileSystem;',
        '$archive = [System.IO.Compression.ZipFile]::OpenRead($args[0]);',
        'try {',
        '  foreach ($e in $archive.Entries) { Write-Output $e.FullName }',
        '} finally { $archive.Dispose() }',
      ].join(' ');
      const list = runSubprocess('powershell.exe', ['-NoProfile', '-NonInteractive', '-Command', psScript, archivePath]);
      for (const entry of list.stdout.split(/\r?\n/).filter(Boolean)) {
        validateArchiveEntryName(entry);
      }
      runSubprocess('powershell.exe', [
        '-NoProfile',
        '-NonInteractive',
        '-Command',
        'Expand-Archive -LiteralPath $args[0] -DestinationPath $args[1] -Force',
        archivePath,
        destDir,
      ]);
      return;
    }
    const list = runSubprocess('unzip', ['-Z1', archivePath]);
    for (const entry of list.stdout.split(/\r?\n/).filter(Boolean)) {
      validateArchiveEntryName(entry);
    }
    runSubprocess('unzip', ['-q', '-o', archivePath, '-d', destDir]);
    return;
  }

  if (kind === 'dmg') {
    const mountPoint = path.join(cacheRoot, 'mounts', `mnt-${Date.now()}-${process.pid}`);
    fs.mkdirSync(mountPoint, { recursive: true });
    runSubprocess('hdiutil', [
      'attach',
      '-nobrowse',
      '-readonly',
      '-noautoopen',
      '-mountpoint',
      mountPoint,
      archivePath,
    ]);
    try {
      const appSource = path.join(mountPoint, 'Protector4J.app');
      if (!fs.existsSync(appSource)) {
        throw new Error(`Protector4J.app not found inside mounted DMG: ${archivePath}`);
      }
      runSubprocess('ditto', [appSource, path.join(destDir, 'Protector4J.app')]);
    } finally {
      try {
        runSubprocess('hdiutil', ['detach', mountPoint]);
      } catch {
        try {
          runSubprocess('hdiutil', ['detach', '-force', mountPoint]);
        } catch {
          // Best-effort cleanup
        }
      }
      fs.rmSync(mountPoint, { recursive: true, force: true });
    }
    return;
  }

  throw new Error(`Unsupported archive kind: ${kind}`);
}

export function appendGithubPath(dirPath, env = process.env) {
  const githubPathFile = env.GITHUB_PATH;
  if (githubPathFile) {
    fs.appendFileSync(githubPathFile, `${dirPath}${os.EOL}`, 'utf8');
  }
}

export function writeGithubOutput(name, value, env = process.env) {
  const githubOutputFile = env.GITHUB_OUTPUT;
  if (!githubOutputFile) {
    return;
  }
  const strValue = String(value);
  if (strValue.includes('\n') || strValue.includes('\r')) {
    const delimiter = `P4J_EOF_${Date.now()}_${Math.random().toString(16).slice(2)}`;
    fs.appendFileSync(
      githubOutputFile,
      `${name}<<${delimiter}${os.EOL}${strValue}${os.EOL}${delimiter}${os.EOL}`,
      'utf8'
    );
  } else {
    fs.appendFileSync(githubOutputFile, `${name}=${strValue}${os.EOL}`, 'utf8');
  }
}

export function readActionInput(name, env = process.env) {
  const envKey = `INPUT_${name.replace(/ /g, '_').toUpperCase()}`;
  return (env[envKey] || '').trim();
}

/**
 * Full action execution pipeline. Injectable dependencies make it cleanly unit-testable.
 */
export async function executeAction(options = {}) {
  const env = options.env || process.env;
  const nodePlatform = options.nodePlatform || process.platform;
  const nodeArch = options.nodeArch || process.arch;
  const logger = options.logger || console;

  const version = options.version ?? (readActionInput('version', env) || '7.0.1');
  const sha256 = options.sha256 ?? readActionInput('sha256', env);
  const region = options.region ?? (readActionInput('download-region', env) || 'com');
  const taskFile = options.taskFile ?? readActionInput('task-file', env);
  const rawArgs = options.args ?? readActionInput('args', env);
  const workingDirectory = options.workingDirectory ?? readActionInput('working-directory', env);
  const baseUrlOverride = options.baseUrlOverride ?? (env.P4J_ACTION_DOWNLOAD_BASE_URL || '');

  const spec = resolveArtifactSpec({
    version,
    sha256,
    region,
    baseUrlOverride,
    nodePlatform,
    nodeArch,
  });

  const cacheRoot = options.cacheRoot || resolveCacheRoot(env, nodePlatform);
  const versionDir = path.join(cacheRoot, spec.version, spec.platform.id);
  const completeMarker = path.join(versionDir, '.complete');
  const cliPath = path.join(versionDir, spec.platform.cliRelativePath);
  const installDir = path.join(versionDir, spec.platform.binDirRelativePath);

  if (fs.existsSync(completeMarker) && fs.existsSync(cliPath)) {
    logger.log(`[setup-protector4j] Cache hit for Protector4J ${spec.version} (${spec.platform.id}): ${installDir}`);
  } else {
    fs.rmSync(versionDir, { recursive: true, force: true });
    const archivePath = path.join(cacheRoot, 'downloads', spec.fileName);
    logger.log(`[setup-protector4j] Downloading Protector4J ${spec.version} (${spec.platform.id}) from ${spec.downloadUrl}`);
    await downloadAndVerify(spec.downloadUrl, archivePath, spec.expectedSha256, {
      retryDelaysMs: options.retryDelaysMs,
    });
    logger.log(`[setup-protector4j] SHA-256 verified (${spec.expectedSha256.slice(0, 12)}…). Extracting…`);
    extractVerifiedArchive(archivePath, versionDir, spec.platform.kind, cacheRoot);

    if (!fs.existsSync(cliPath)) {
      throw new Error(`Expected Protector4J CLI not found after extraction: ${cliPath}`);
    }
    if (nodePlatform !== 'win32') {
      fs.chmodSync(cliPath, 0o755);
    }
    fs.writeFileSync(completeMarker, `${spec.version}\n${spec.expectedSha256}\n`, 'utf8');
  }

  appendGithubPath(installDir, env);
  writeGithubOutput('version', spec.version, env);
  writeGithubOutput('cli-path', cliPath, env);
  writeGithubOutput('install-dir', installDir, env);

  if (taskFile) {
    const extraArgs = parseCliArgs(rawArgs);
    const cliArgs = ['--task-file', taskFile, ...extraArgs];
    const cwd = workingDirectory ? path.resolve(workingDirectory) : process.cwd();
    logger.log(`[setup-protector4j] Running Protector4J task file: ${taskFile}`);
    const runResult = spawnSync(cliPath, cliArgs, {
      cwd,
      env,
      stdio: options.taskStdio || 'inherit',
      shell: false,
    });
    if (runResult.error) {
      throw runResult.error;
    }
    if (runResult.status !== 0) {
      throw new Error(`Protector4J CLI exited with code ${runResult.status}`);
    }
  }

  return {
    version: spec.version,
    cliPath,
    installDir,
    platformId: spec.platform.id,
  };
}
