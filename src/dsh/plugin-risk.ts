import { asRecord, stringEntries } from '../json.js';
import { registrySelector, semver, type SemverParsed } from '../registry/package-version.js';
import type { AbbreviatedVersion } from '../registry/types.js';
import { runtimeDependencySources } from '../dependency-sources.js';
import { Severity, type ScanFinding, type StaticScanReport } from '../scanner/types.js';

export type InstallRiskLevel = 'low' | 'medium' | 'high';
export type InstallRiskStatus = 'pass' | 'warning' | 'danger' | 'unknown';
export type InstallRiskSourceKind = 'npm' | 'github';
export type InstallRiskTargetKind = 'auto' | 'npm' | 'dsh-plugin';
export type InstallRiskPackageKind = Exclude<InstallRiskTargetKind, 'auto'>;

type RiskMeta = Readonly<{
  input: string; sourceKind: InstallRiskSourceKind; sourceLabel: string; sourceUrl: string; pinnedSpec: string;
}>;
export type ParsedPluginSource = Readonly<{
  kind: InstallRiskSourceKind; raw: string; packageName?: string; requestedVersion?: string;
  owner?: string; repository?: string; requestedRef?: string;
}>;
export type InstallRiskCheck = Readonly<{ id: string; label: string; status: InstallRiskStatus; detail: string }>;
export type InstallRiskFinding = Readonly<{
  id: string; title: string; detail: string; severity: 'info' | 'warning' | 'danger'; recommendation: string;
  /** Display-only package path and optional one-based line. Never a local file to open. */
  filePath?: string; lineNumber?: number;
}>;
export type InstallRiskCoverage = Readonly<{
  status: 'manifest-only' | 'unavailable' | 'complete' | 'partial' | 'failed';
  filesScanned: number; filesSkipped: number; truncated: boolean; reason?: string;
  skippedText?: readonly Readonly<{ path: string; reason: 'byte-limit' | 'unreadable' }>[];
  startupReviews: number; deferredRuntimePaths: number;
  severeFindings: number; omittedFindings: number; integrityMismatch: boolean;
}>;
export type InstallRiskAssessment = RiskMeta & Readonly<{
  packageKind: InstallRiskPackageKind; packageName: string; version: string; safeInstallCommand: string;
  riskLevel: InstallRiskLevel; safetyScore: number; summary: string;
  checks: readonly InstallRiskCheck[]; findings: readonly InstallRiskFinding[];
  integrityVerified: boolean | null; inspectedAt: string; coverage: InstallRiskCoverage;
}>;
export type DshManifestRiskInput = RiskMeta & Readonly<{
  manifest: Readonly<Record<string, unknown>>; profile?: string; availableFiles?: readonly string[];
  patchFileExists?: boolean; currentDshToolsVersion?: string; staticScan?: StaticScanReport;
  integrityVerified?: boolean | null;
  skippedText?: InstallRiskCoverage['skippedText'];
}>;
export type InstallManifestRiskInput = DshManifestRiskInput & { readonly targetKind?: InstallRiskTargetKind };

const LIFECYCLE_SCRIPTS = ['preinstall', 'install', 'postinstall'] as const;
const GIT_PACK_SCRIPTS = ['prepack', 'prepare', 'postpack'] as const;
const REMOTE_OR_SHELL = /(?:\bcurl\b|\bwget\b|Invoke-WebRequest|DownloadString|\|\s*(?:sh|bash|zsh|pwsh|powershell)\b|child_process|\beval\s*\()/i;
const UNSAFE_SPEC = /^(?:git(?:\+[^:]+)?:|https?:|file:|link:|workspace:)|^(?:latest|next|\*)$/i;
const SHARED_DSH_PACKAGE = /^(?:@deepseek-ai\/cordis|@deepseek-ai\/dsh(?:$|-))/;
const SAFE_PROFILE_NAME = /^[A-Za-z0-9._-]+$/;

export { isRecord as isJsonObject } from '../json.js';
const asStringRecord = (value: unknown) => Object.fromEntries(stringEntries(value));
export const normalizePatchPath = (path: string) => path.replaceAll('\\', '/').replace(/^\.\//, '').replace(/^\/+/, '');
export const unsafePatchPath = (path: string) => /^(?:[a-z]:|[\\/])|(?:^|[\\/])\.\.(?:[\\/]|$)|[\x00-\x1f]/i.test(path);
const normalizeArchivePath = (path: string) => normalizePatchPath(path).replace(/^package\//, '').replace(/^\/+/, '');

export function getBundlePatchPath(manifest: Readonly<Record<string, unknown>>): string | undefined {
  const patch = asRecord(asRecord(manifest.dsh).bundle).patch;
  return typeof patch === 'string' && patch.trim() ? patch.trim() : undefined;
}

export function classifyInstallRiskPackage(
  manifest: Readonly<Record<string, unknown>>,
  targetKind: InstallRiskTargetKind = 'auto',
): InstallRiskPackageKind {
  if (targetKind !== 'auto' && targetKind !== 'npm' && targetKind !== 'dsh-plugin') {
    throw new Error('安装目标类型必须是 auto、npm 或 dsh-plugin。');
  }
  if (targetKind !== 'auto') return targetKind;
  const keywords = Array.isArray(manifest.keywords) ? manifest.keywords : [];
  return Object.hasOwn(manifest, 'dsh') ||
    Object.hasOwn(asRecord(manifest.engines), 'dsh') ||
    Object.hasOwn(asRecord(manifest.peerDependencies), '@deepseek-ai/dsh-tools') ||
    keywords.some((k) => typeof k === 'string' && k.trim().toLowerCase() === 'dsh-plugin')
    ? 'dsh-plugin' : 'npm';
}

function comparatorMatches(version: SemverParsed, token: string): boolean {
  const t = token.trim();
  if (!t || t === '*' || /^x$/i.test(t)) return true;
  const wild = t.match(/^(\d+)(?:\.(\d+))?\.(?:x|\*)$/i);
  if (wild) return version.major === Number(wild[1]) && (wild[2] === undefined || version.minor === Number(wild[2]));
  const m = t.match(/^(\^|~|>=|<=|>|<|=)?\s*(v?\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?)/);
  const base = m ? semver.parse(m[2]) : null;
  if (!m || !base) return false;
  const cmp = semver.compare(version, base), op = m[1] ?? '=';
  if (op === '^' || op === '~') {
    const upper = op === '~' || (base.major === 0 && base.minor > 0)
      ? `${base.major}.${base.minor + 1}.0`
      : base.major > 0 ? `${base.major + 1}.0.0` : `0.0.${base.patch + 1}`;
    return cmp >= 0 && semver.compare(version, upper) < 0;
  }
  return op === '>=' ? cmp >= 0 : op === '<=' ? cmp <= 0 : op === '>' ? cmp > 0 : op === '<' ? cmp < 0 : cmp === 0;
}

/** Return whether a common npm peer range includes a concrete version. */
export function peerRangeIncludes(range: string, version: string): boolean {
  const parsed = semver.parse(version.trim());
  if (!parsed) return false;
  return range.split('||').some((alt) => {
    const tokens = alt.trim().split(/\s+/).filter(Boolean);
    return tokens.length > 0 && tokens.every((token) => comparatorMatches(parsed, token));
  });
}

export function parsePluginSource(input: string): ParsedPluginSource {
  const raw = input.trim();
  if (!raw) throw new Error('请输入 npm 包名或 GitHub 仓库地址。');
  const github = raw.match(/^(?:https?:\/\/github\.com\/|github:)([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?(?:#([^\s]+))?(?:\/)?$/i);
  if (github) return { kind: 'github', raw, owner: github[1], repository: github[2], requestedRef: github[3] };
  if (/^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/.test(raw)) {
    const [owner, repository] = raw.split('/');
    return { kind: 'github', raw, owner, repository };
  }
  const splitAt = raw.lastIndexOf('@');
  const packageName = splitAt > 0 ? raw.slice(0, splitAt) : raw;
  if (!/^(?:@[a-z0-9._~-]+\/)?[a-z0-9._~-]+$/i.test(packageName)) {
    throw new Error('无法识别该地址。请输入 npm 包名、owner/repo 或 github.com 仓库地址。');
  }
  const requestedVersion = splitAt > 0 ? registrySelector(raw.slice(splitAt + 1)) : undefined;
  return { kind: 'npm', raw, packageName, requestedVersion };
}

export const analyzeDshPluginManifest = (input: DshManifestRiskInput): InstallRiskAssessment =>
  analyzeManifest(input, 'dsh-plugin');

export const analyzeInstallManifest = (input: InstallManifestRiskInput): InstallRiskAssessment =>
  analyzeManifest(input, classifyInstallRiskPackage(input.manifest, input.targetKind));

// Scanner findings may come from plugins. Only project a small, relative
// display location. In particular, never spread source excerpts into a card.
function findingLocation({ filePath, lineNumber }: ScanFinding): Pick<InstallRiskFinding, 'filePath' | 'lineNumber'> {
  if (typeof filePath !== 'string' || filePath.length > 512 || !/^[\p{L}\p{M}\p{N}_@+./ -]+$/u.test(filePath) ||
      filePath.split('/').some(part => !part || part.startsWith(' ') || /[. ]$/.test(part)) ||
      /(?:npm_|gh[pousr]_|github_pat_)[a-z0-9_]{20,}|(?:AKIA|ASIA)[A-Z0-9]{16}/i.test(filePath)) return {};
  return typeof lineNumber === 'number' && Number.isSafeInteger(lineNumber) && lineNumber > 0 ? { filePath, lineNumber } : { filePath };
}

function analyzeManifest(input: DshManifestRiskInput, packageKind: InstallRiskPackageKind): InstallRiskAssessment {
  const { manifest } = input, isPlugin = packageKind === 'dsh-plugin';
  const packageName = typeof manifest.name === 'string' ? manifest.name : isPlugin ? '<unnamed-plugin>' : '<unnamed-package>';
  const version = typeof manifest.version === 'string' ? manifest.version : 'unversioned';
  const dependencies = asStringRecord(manifest.dependencies), peerDependencies = asStringRecord(manifest.peerDependencies);
  const scripts = asStringRecord(manifest.scripts);
  const findings: InstallRiskFinding[] = [], checks: InstallRiskCheck[] = [];
  const addCheck = (id: string, label: string, status: InstallRiskStatus, detail: string) =>
    checks.push({ id, label, status, detail });
  const addFinding = (id: string, title: string, detail: string, severity: InstallRiskFinding['severity'],
      recommendation: string, signal?: ScanFinding) =>
    findings.push({ id, title, detail, severity, recommendation, ...(signal && findingLocation(signal)) });
  const report = (
    cid: string, label: string, status: 'warning' | 'danger', detail: string,
    fid: string, title: string, rec: string, fDetail = detail,
  ) => {
    addCheck(cid, label, status, detail);
    addFinding(fid, title, fDetail, status, rec);
  };
  const installScripts = input.sourceKind === 'github' ? [...LIFECYCLE_SCRIPTS, ...GIT_PACK_SCRIPTS] : LIFECYCLE_SCRIPTS;
  const lifecycle = installScripts.filter((name) => scripts[name]);
  const signals = input.staticScan?.findings ?? [];
  const severe = (f: ScanFinding) => f.severity === Severity.High || f.severity === Severity.Critical;
  if (lifecycle.length === 0) addCheck('lifecycle', '生命周期脚本', 'pass', '未声明安装时自动执行脚本');
  else {
    const danger = lifecycle.some((name) => REMOTE_OR_SHELL.test(scripts[name] ?? '')) ||
      signals.some(f => f.ruleId === 'install-script' && severe(f));
    report('lifecycle', '生命周期脚本', danger ? 'danger' : 'warning', lifecycle.map((n) => `${n}: ${scripts[n]}`).join(' · '),
      'lifecycle-script', danger ? '安装脚本存在高风险行为' : '安装时会自动运行脚本',
      '先审查脚本及其调用文件；需要构建时仅显式允许已确认的包。');
  }
  if (isPlugin) {
    const runtimeDshDeps = Object.keys(dependencies).filter((name) => SHARED_DSH_PACKAGE.test(name));
    const duplicated = runtimeDshDeps.filter((name) => name in peerDependencies);
    if (runtimeDshDeps.length === 0) addCheck('host-dependencies', 'DSH 核心依赖', 'pass', '未把宿主核心包打进运行时依赖');
    else {
      const joined = runtimeDshDeps.join(', ');
      report('host-dependencies', 'DSH 核心依赖', 'danger', `${joined} 位于 dependencies`,
        'duplicate-dsh-runtime', '@deepseek-ai 运行时可能被重复安装',
        '把宿主提供的核心包移到 peerDependencies，并仅在 devDependencies 中保留开发版本。',
        `${joined} 应由 DSH 宿主提供，而不是随插件复制。`);
    }
    if (duplicated.length > 0) {
      addFinding('duplicate-dependency-declaration', '同一核心包同时出现在 dependencies 与 peerDependencies',
        duplicated.join(', '), 'danger', '删除 dependencies 中的重复声明，避免 Loader、工具注册表或上下文类型出现多份实例。');
    }
  }
  const unsafeDeps = runtimeDependencySources(manifest)
    .filter(({ git, remoteArchive, spec }) => git || remoteArchive || UNSAFE_SPEC.test(spec))
    .map(({ name, spec, git, remoteArchive }) =>
      git ? `${name}（${git === 'commit' ? 'Git 提交' : '未固定 Git 提交'}）`
        : remoteArchive || /^https?:/i.test(spec) ? `${name}（远程归档）` : `${name}@${spec}`,
    );
  if (unsafeDeps.length > 0) {
    report('dependency-specs', '依赖来源', 'warning', unsafeDeps.join(', '), 'unpinned-dependencies',
      '依赖来源未固定或绕过 npm 版本', '固定到审核过的 npm 版本或不可变 commit，避免安装内容随时间变化。');
  } else addCheck('dependency-specs', '依赖来源', 'pass', '运行时依赖均使用 registry 版本范围');
  if (isPlugin) {
    const patch = getBundlePatchPath(manifest);
    if (!patch) {
      report('bundle-manifest', 'Bundle 声明', 'danger', '缺少 dsh.bundle.patch', 'missing-bundle-patch',
        '缺少 dsh.bundle.patch', '在 package.json 中声明 dsh.bundle.patch，并发布对应的 patch 文件。',
        '该包会被安装成普通依赖，但不会成为可激活的 DSH bundle。');
    } else {
      addCheck('bundle-manifest', 'Bundle 声明', 'pass', patch);
      const normalized = normalizeArchivePath(patch);
      const exists = input.patchFileExists ?? input.availableFiles?.some((f) => normalizeArchivePath(f) === normalized);
      if (unsafePatchPath(patch)) {
        report('patch-file', 'Patch 文件', 'danger', 'patch 路径越出包目录', 'unsafe-patch-path',
          'Bundle patch 路径不安全', '使用包内相对路径，例如 ./cordis.patch.yml。', patch);
      } else if (exists === true) addCheck('patch-file', 'Patch 文件', 'pass', `${patch} 已包含在发布内容中`);
      else if (exists === false) {
        report('patch-file', 'Patch 文件', 'danger', `${patch} 不存在`, 'missing-patch-file',
          '声明的 patch 文件未发布', '把 patch 文件加入 package.json 的 files 列表并重新发布。', `${patch} 不在已检查的包内容中。`);
      } else addCheck('patch-file', 'Patch 文件', 'unknown', '当前来源无法确认文件是否存在');
    }
    const toolsPeer = peerDependencies['@deepseek-ai/dsh-tools'];
    if (!toolsPeer) addCheck('peer-version', 'DSH peer 版本', 'unknown', '未声明 @deepseek-ai/dsh-tools peer');
    else if (!input.currentDshToolsVersion) addCheck('peer-version', 'DSH peer 版本', 'unknown', `声明 ${toolsPeer}，未取得当前版本`);
    else if (peerRangeIncludes(toolsPeer, input.currentDshToolsVersion)) {
      addCheck('peer-version', 'DSH peer 版本', 'pass', `${toolsPeer} 包含当前预览基线 ${input.currentDshToolsVersion}`);
    } else {
      report('peer-version', 'DSH peer 版本', 'danger', `${toolsPeer} 不包含当前预览基线 ${input.currentDshToolsVersion}`,
        'incompatible-dsh-tools-peer', '@deepseek-ai/dsh-tools peer 版本不兼容',
        '在与当前 DSH 版本完成真实调用测试后更新 peerDependencies。',
        `插件声明 ${toolsPeer}，npm 的 DSH next 基线为 ${input.currentDshToolsVersion}。`);
    }
  }
  // Rank the display sample independently of the decision. A lifecycle script is
  // already represented above, including any scanner severity escalation.
  const visible = signals.filter(f => f.severity !== Severity.Low && !(lifecycle.length && f.ruleId === 'install-script'));
  const rank = { critical: 0, high: 1, medium: 2, low: 3 };
  const sample = visible.sort((a, b) => rank[a.severity] - rank[b.severity]).slice(0, 6);
  for (const f of sample) {
    addFinding(`scanner-${f.ruleId}`, f.ruleName, f.message, severe(f) ? 'danger' : 'warning',
      f.recommendation ?? '安装前查看完整扫描证据。', f);
  }
  const scan = input.sourceKind === 'npm' ? input.staticScan?.contentScan : undefined;
  const coverage: InstallRiskCoverage = {
    status: input.sourceKind === 'github' ? 'manifest-only' : scan?.status ?? 'unavailable',
    filesScanned: scan?.filesScanned ?? 0, filesSkipped: scan?.filesSkipped ?? 0,
    truncated: scan?.truncated ?? false, ...(scan?.reason && { reason: scan.reason.slice(0, 512) }),
    ...(scan && input.skippedText?.length && { skippedText: input.skippedText.slice(0, 8) }),
    startupReviews: scan?.startupAnalysis?.reviews.length ?? 0,
    deferredRuntimePaths: scan?.startupAnalysis?.deferredRuntimePaths ?? 0,
    severeFindings: countSevereFindings(signals), omittedFindings: visible.length - sample.length,
    integrityMismatch: signals.some(f => f.ruleId === 'content-integrity-mismatch'),
  };
  const integrityVerified = input.integrityVerified ?? null;
  const failed = integrityVerified === false && (!scan || coverage.integrityMismatch);
  if (input.sourceKind === 'npm' && integrityVerified !== true) {
    addFinding('source-integrity-unverified',
      failed ? '发布内容完整性验证失败' : '未能验证发布内容完整性',
      failed ? '下载内容未通过 npm 发布摘要验证。' : '本次扫描没有完成 tarball 下载和摘要验证。',
      failed ? 'danger' : 'warning', '不要安装未通过摘要验证的内容；检查网络后重新扫描。');
  }
  const sourceStatus: InstallRiskStatus = input.sourceKind === 'github' || integrityVerified === true
    ? 'pass' : failed ? 'danger' : 'warning';
  checks.unshift({
    id: 'source-pin', label: '来源固定', status: sourceStatus,
    detail: input.sourceKind === 'npm'
      ? `${packageName}@${version}${integrityVerified ? '，完整性已验证' : '，未完成完整性验证'}` : input.pinnedSpec,
  });
  const omittedPenalty = visible.slice(sample.length).reduce((sum, f) => sum + (severe(f) ? 24 : 10), 0);
  const penalty = findings.reduce((s, f) => s + (f.severity === 'danger' ? 24 : f.severity === 'warning' ? 10 : 3), omittedPenalty);
  const safetyScore = Math.max(0, Math.min(100 - penalty, typeof input.staticScan?.score === 'number' ? input.staticScan.score : 100));
  const riskLevel: InstallRiskLevel = coverage.severeFindings > 0 || findings.some((f) => f.severity === 'danger') || safetyScore < 50
    ? 'high' : findings.some((f) => f.severity === 'warning') || safetyScore < 80 ? 'medium' : 'low';
  const profile = input.profile?.trim() || 'web';
  if (isPlugin && !SAFE_PROFILE_NAME.test(profile)) {
    throw new Error('DSH profile 名称只能包含字母、数字、点、下划线和连字符。');
  }
  const command = isPlugin ? `dsh plugin --profile ${profile} add` : 'npm install';
  const safeInstallCommand = `${command} ${input.pinnedSpec}${lifecycle.length ? ' --ignore-scripts' : ''}`;
  const summary = riskLevel === 'medium' ? '可以继续评估，但安装前应处理黄色警告。'
    : riskLevel === 'high' ? `发现${isPlugin ? '会阻止可靠加载或' : ''}需要人工审查的高风险项${isPlugin ? '。' : '，安装前应处理。'}`
    : isPlugin ? '未发现明显的 DSH 安装契约问题，仍建议先在隔离 profile 中验证。'
    : '本次检查未发现明显的 npm 安装风险，仍建议先在隔离环境中验证。';
  return {
    input: input.input, sourceKind: input.sourceKind, packageKind, sourceLabel: input.sourceLabel,
    sourceUrl: input.sourceUrl, packageName, version, pinnedSpec: input.pinnedSpec, safeInstallCommand,
    riskLevel, safetyScore, summary, checks, findings, coverage, integrityVerified, inspectedAt: new Date().toISOString(),
  };
}

export const manifestToRecord = (manifest: AbbreviatedVersion): Readonly<Record<string, unknown>> =>
  ({ ...manifest }) as unknown as Readonly<Record<string, unknown>>;

export const countSevereFindings = (findings: readonly ScanFinding[]): number =>
  findings.filter((f) => f.severity === Severity.Critical || f.severity === Severity.High).length;
