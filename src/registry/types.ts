/** TypeScript type definitions for the npm registry API v2. */

type StringMap = Readonly<Record<string, string>>;
type SearchAccount = { readonly username: string; readonly email: string };
export type PackagePerson = { readonly name: string; readonly email?: string; readonly url?: string } | string;
export type PackageRepository = { readonly type: string; readonly url: string } | string;

export const repositoryToString = (repo?: PackageRepository) =>
  !repo || typeof repo === 'string' ? repo ?? '' : `${repo.type}:${repo.url}`;
interface Digest { readonly integrity?: string; readonly shasum?: string }
export interface DistMetadata extends Digest {
  readonly tarball: string; readonly fileCount?: number; readonly unpackedSize?: number;
  readonly signatures?: ReadonlyArray<{ readonly keyid: string; readonly sig: string }>;
}
export interface AbbreviatedVersion extends Digest {
  readonly name: string; readonly version: string; readonly dist: DistMetadata; readonly deprecated?: string;
  readonly dependencies?: StringMap; readonly devDependencies?: StringMap;
  readonly optionalDependencies?: StringMap; readonly peerDependencies?: StringMap;
  readonly bundleDependencies?: readonly string[]; readonly engines?: StringMap;
  readonly hasInstallScript?: boolean; readonly hasShrinkwrap?: boolean; readonly _hasShrinkwrap?: boolean;
  readonly scripts?: StringMap; readonly bin?: StringMap; readonly directories?: StringMap;
}
interface PackageSummary { readonly name: string; readonly description?: string; readonly keywords?: readonly string[] }
export interface PackageMetadata extends PackageSummary {
  readonly modified: string; readonly 'dist-tags': StringMap; readonly versions: Readonly<Record<string, AbbreviatedVersion>>;
  readonly homepage?: string; readonly repository?: PackageRepository; readonly author?: PackagePerson;
  readonly maintainers?: ReadonlyArray<{ readonly name: string; readonly email: string }>;
  readonly license?: string; readonly readme?: string; readonly readmeFilename?: string; readonly time?: StringMap;
}
export interface SearchResult {
  readonly package: PackageSummary & {
    readonly scope: string; readonly version: string; readonly date: string;
    readonly links: Readonly<{ npm: string; homepage?: string; repository?: string; bugs?: string }>;
    readonly publisher: SearchAccount; readonly maintainers: readonly SearchAccount[];
  };
  readonly score: { readonly final: number; readonly detail: Readonly<{ quality: number; popularity: number; maintenance: number }> };
  readonly searchScore: number;
}

export class NpmRegistryError extends Error {
  constructor(message: string, public readonly statusCode?: number, public readonly statusText?: string) {
    super(message);
    this.name = 'NpmRegistryError';
  }
}

export interface ValidationResult { readonly valid: boolean; readonly reason?: string; }

export interface PackageIdentifier {
  readonly name: string; readonly version?: string; readonly scope?: string; readonly fullName: string;
}
