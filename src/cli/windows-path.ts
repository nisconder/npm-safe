import { execFileSync } from "node:child_process";
import path from "node:path";
export type WindowsPathScope = "User" | "Machine";
export interface WindowsPathSnapshot { readonly value: string | null; readonly kind: "String" | "ExpandString" | null }
export interface WindowsPathStore {
  read(scope: WindowsPathScope): WindowsPathSnapshot;
  write(scope: WindowsPathScope, expected: WindowsPathSnapshot, value: string): void;
}
export type WindowsPathInvoker = (script: string, input: string) => string;
type UpdateOpts = {
  readonly scope: WindowsPathScope; readonly remove?: boolean;
  readonly store?: WindowsPathStore; readonly environment?: Readonly<NodeJS.ProcessEnv>;
};
export const MAX_WINDOWS_PATH_CHARS = 32_766;

export function planWindowsPath(current: string | null, directory: string, remove = false,
  environment: Readonly<NodeJS.ProcessEnv> = process.env) {
  if (!directory || /[;\0\r\n]/.test(directory)) throw new Error("The shim directory cannot be represented as one Windows PATH entry.");
  const vars = new Map(Object.entries(environment).map(([k, v]) => [k.toLowerCase(), v]));
  function normalize(raw: string) {
    let value = raw.trim().replace(/^"(.*)"$/, "$1");
    for (let pass = 0; pass < 8 && value.includes("%"); pass++) {
      let size = value.length;
      const next = value.replace(/%([^%]+)%/g, (ref, name: string) => {
        const text = vars.get(name.toLowerCase()) ?? ref;
        if ((size += text.length - ref.length) > MAX_WINDOWS_PATH_CHARS) throw new Error("Expanded PATH entry exceeds the Windows limit.");
        return text;
      });
      if (next === value) break;
      value = next;
    }
    return path.win32.normalize(value).replace(/[\\/]+$/, "").toLowerCase();
  }
  const target = normalize(directory), rest: string[] = [];
  let match: string | undefined;
  for (const entry of current ? current.split(";") : []) {
    if (entry && normalize(entry) === target) match ??= entry;
    else rest.push(entry);
  }
  if (remove) return rest.join(";");
  const next = [match ?? directory, ...rest].join(";");
  if (next !== current && next.length > MAX_WINDOWS_PATH_CHARS)
    throw new Error(`Windows PATH would contain ${next.length} characters (maximum ${MAX_WINDOWS_PATH_CHARS}); it was not changed. ` +
      "Use npm-safe gate shell --file <PowerShell-profile> to install shell wrappers without editing PATH.");
  return next;
}
const PATH_SCRIPT = String.raw`$ErrorActionPreference = 'Stop'
[Console]::InputEncoding = [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
$p = [Console]::In.ReadToEnd() | ConvertFrom-Json
$t = @{
  User = @([Microsoft.Win32.Registry]::CurrentUser, 'Environment')
  Machine = @([Microsoft.Win32.Registry]::LocalMachine, 'SYSTEM\CurrentControlSet\Control\Session Manager\Environment')
}[$p.scope]
if (-not $t) { throw 'Unsupported PATH scope.' }
if ($p.action -notin 'read', 'write') { throw 'Unsupported PATH action.' }
$w = $p.action -eq 'write'
$k = $t[0].OpenSubKey($t[1], $w)
if (-not $k -and $w) { $k = $t[0].CreateSubKey($t[1]) }
$noExp = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
try {
  $cur = $kind = $null
  if ($k) {
    $cur = $k.GetValue('Path', $null, $noExp)
    if ($null -ne $cur) {
      $kind = $k.GetValueKind('Path').ToString()
      if ($kind -notin 'String', 'ExpandString') { throw 'PATH has an unsupported registry value type; it was not changed.' }
    }
  }
  if (-not $w) { @{value=$cur; kind=$kind} | ConvertTo-Json -Compress; return }
  if ($cur -cne $p.expected.value -or $kind -cne $p.expected.kind) {
    throw 'PATH changed concurrently; run the command again. It was not overwritten.'
  }
  $next = [string]$p.value
  if ($next.Length -gt 32766 -or $next.IndexOf([char]0) -ge 0) {
    throw 'PATH exceeds the Windows value limit; it was not changed. Use a shell profile wrapper instead.'
  }
  $nk = if ($null -eq $kind) { 'ExpandString' } else { $kind }
  $k.SetValue('Path', $next, [Microsoft.Win32.RegistryValueKind]::$nk)
  if ($k.GetValue('Path', $null, $noExp) -cne $next) { throw 'PATH verification failed after writing the registry value.' }
} finally { if ($k) { $k.Dispose() } }
try {
  Add-Type -Namespace NpmSafe -Name EnvironmentNotification -MemberDefinition '
[System.Runtime.InteropServices.DllImport("user32.dll", CharSet=System.Runtime.InteropServices.CharSet.Unicode)]
public static extern System.IntPtr SendMessageTimeout(
  System.IntPtr w, uint m, System.UIntPtr wp, string lp, uint f, uint t, out System.UIntPtr r);'
  $r = [UIntPtr]::Zero
  [void][NpmSafe.EnvironmentNotification]::SendMessageTimeout([IntPtr]0xffff, 0x1a, [UIntPtr]::Zero, 'Environment', 2, 2000, [ref]$r)
} catch {}
'ok'`;
export function windowsPathStore(invoke: WindowsPathInvoker = (script, input) => {
  const ps = path.win32.join(process.env.SystemRoot ?? "C:\\Windows", "System32/WindowsPowerShell/v1.0/powershell.exe");
  return execFileSync(ps, ["-NoProfile", "-NonInteractive", "-Command", script], { encoding: "utf8", input, windowsHide: true });
}): WindowsPathStore {
  return {
    read(scope) {
      const res = JSON.parse(invoke(PATH_SCRIPT, JSON.stringify({ action: "read", scope }))) as WindowsPathSnapshot;
      const bad = (res.value !== null && typeof res.value !== "string") || ![null, "String", "ExpandString"].includes(res.kind);
      if (bad) throw new Error("Could not read the raw Windows PATH value.");
      return res;
    },
    write: (scope, expected, value) => void invoke(PATH_SCRIPT, JSON.stringify({ action: "write", scope, expected, value })),
  };
}
export function updateWindowsPath(directory: string, options: UpdateOpts): "updated" | "already" | "removed" | "absent" {
  const store = options.store ?? windowsPathStore();
  const previous = store.read(options.scope);
  const next = planWindowsPath(previous.value, directory, options.remove, options.environment);
  if (next === (previous.value ?? "")) return options.remove ? "absent" : "already";
  store.write(options.scope, previous, next);
  return options.remove ? "removed" : "updated";
}
