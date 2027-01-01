/**
 * Pinned Protector4J release catalog and host platform resolution.
 *
 * Security model (fail-closed):
 * - Known releases embed authoritative SHA-256 checksums for every supported platform.
 * - Unknown versions MUST supply an explicit 64-character hex `sha256` input;
 *   this action never downloads or executes an unverified release archive.
 */

export const DEFAULT_VERSION = '7.0.1';

export const PINNED_RELEASES = Object.freeze({
  '7.0.1': Object.freeze({
    'macos-arm64': '539673bb0b2efc8961e9b3d9030e13d703dc3b514de546d11edb395db25e288a',
    'macos-x64': '66698f3771b0dd3d19c9656bee6456102d87f858576cdb9da614530d4259bcfe',
    'windows-x64': '92fbb66f8d062911dacf039aaa10ceb857dc31aaa26b404901482d7a934cd35c',
    'linux-x64': 'e090f1e32e97fd246fc0a3e6fe3f59b25231b723563cbd48d39c3f258eac5ed6',
  }),
});

export const DOWNLOAD_BASE_URLS = Object.freeze({
  com: 'https://dl.protector4j.com/protector4j/releases',
  cn: 'https://dl.protector4j.cn/protector4j/releases',
});

const VERSION_PATTERN = /^\d+\.\d+\.\d+$/;
const SHA256_PATTERN = /^[0-9a-f]{64}$/;

/**
 * Map Node's process.platform and process.arch to a Protector4J release platform descriptor.
 */
export function resolvePlatform(nodePlatform = process.platform, nodeArch = process.arch) {
  if (nodePlatform === 'linux' && nodeArch === 'x64') {
    return {
      id: 'linux-x64',
      kind: 'tar.gz',
      suffix: '.tar.gz',
      cliRelativePath: 'protector4j/p4j',
      binDirRelativePath: 'protector4j',
    };
  }
  if (nodePlatform === 'win32' && nodeArch === 'x64') {
    return {
      id: 'windows-x64',
      kind: 'zip',
      suffix: '.zip',
      cliRelativePath: 'protector4j/p4j.exe',
      binDirRelativePath: 'protector4j',
    };
  }
  if (nodePlatform === 'darwin' && (nodeArch === 'arm64' || nodeArch === 'x64')) {
    return {
      id: nodeArch === 'arm64' ? 'macos-arm64' : 'macos-x64',
      kind: 'dmg',
      suffix: '.dmg',
      cliRelativePath: 'Protector4J.app/Contents/Resources/protector4j/p4j',
      binDirRelativePath: 'Protector4J.app/Contents/Resources/protector4j',
    };
  }
  throw new Error(
    `Unsupported runner platform: ${nodePlatform}/${nodeArch}. Supported platforms: linux-x64, windows-x64, macos-arm64, macos-x64.`
  );
}

/**
 * Validate version, region, and expected SHA-256 (fail-closed if unpinned and no sha256 given).
 */
export function resolveArtifactSpec({
  version = DEFAULT_VERSION,
  sha256 = '',
  region = 'com',
  baseUrlOverride = '',
  nodePlatform = process.platform,
  nodeArch = process.arch,
} = {}) {
  const normalizedVersion = String(version || DEFAULT_VERSION).trim();
  if (!VERSION_PATTERN.test(normalizedVersion)) {
    throw new Error(
      `Invalid Protector4J version "${normalizedVersion}". Expected three-segment version like "${DEFAULT_VERSION}".`
    );
  }

  const platform = resolvePlatform(nodePlatform, nodeArch);
  const normalizedRegion = String(region || 'com').trim().toLowerCase();
  if (!baseUrlOverride && !(normalizedRegion in DOWNLOAD_BASE_URLS)) {
    throw new Error(
      `Invalid download-region "${region}". Supported values: com, cn.`
    );
  }

  const explicitSha = String(sha256 || '').trim().toLowerCase();
  const pinnedSha = PINNED_RELEASES[normalizedVersion]?.[platform.id] || '';

  let expectedSha256 = '';
  if (explicitSha) {
    if (!SHA256_PATTERN.test(explicitSha)) {
      throw new Error(
        `Invalid sha256 input "${sha256}". Must be a 64-character hexadecimal SHA-256 digest.`
      );
    }
    expectedSha256 = explicitSha;
  } else if (pinnedSha) {
    expectedSha256 = pinnedSha;
  } else {
    throw new Error(
      `No pinned SHA-256 checksum for Protector4J ${normalizedVersion} (${platform.id}). ` +
        `Refusing unverified download (fail-closed). Provide the explicit "sha256" input for custom versions.`
    );
  }

  const fileName = `protector4j-${normalizedVersion}-${platform.id}${platform.suffix}`;
  const baseUrl = (baseUrlOverride || DOWNLOAD_BASE_URLS[normalizedRegion]).replace(/\/+$/, '');
  const downloadUrl = `${baseUrl}/${fileName}`;

  return {
    version: normalizedVersion,
    platform,
    fileName,
    downloadUrl,
    expectedSha256,
  };
}
