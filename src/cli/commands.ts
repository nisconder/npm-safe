import type { Command } from "commander";
import type { NpmSafeEngine } from "../index.js";
import { Severity } from "../scanner/types.js";
import { t, setLocale, getLocale } from "./i18n.js";
import { failCommand as fail, withEngine } from "./shared.js";

/** Small commands share the engine lifecycle. Only open the database after parsing and validating arguments. */
export function registerEngineCommands(program: Command) {
  function run<A extends unknown[]>(group: Command, cmd: string, help: string,
    action: (engine: NpmSafeEngine, ...args: A) => void | Promise<void>) {
    return group.command(cmd).description(help).action((...args: A) => withEngine(program, engine => action(engine, ...args)));
  }
  const json = (local?: boolean) => local ?? program.opts().json;
  run(program, "search <query>", "Search the npm registry for packages matching a query",
    async (engine, query: string, opts: { size: string; json?: boolean }) => {
      const size = Math.max(1, Math.min(250, parseInt(opts.size, 10) || 20));
      const results = await engine.searchPackages(query, size);
      if (json(opts.json)) return console.log(JSON.stringify(results, null, 2));
      if (!results.length) return console.log(t("search.noResults"));
      for (const { package: pkg, searchScore } of results) {
        const desc = pkg.description ? ` — ${pkg.description}` : "";
        console.log(`${pkg.name}@${pkg.version}${desc} [searchScore ${searchScore.toFixed(2)}]`);
      }
    }).option("-j, --json", "Output raw JSON").option("-s, --size <number>", "Maximum number of results", "20");

  const watch = program.command("watch").description("Manage the package watchlist");
  run(watch, "list", "List all watched packages", async engine => {
    const list = await engine.getWatchlist();
    if (!list.length) return console.log(t("watch.list.empty"));
    console.log(`${t("watch.list.header")}:`);
    for (const name of list) console.log(`  - ${name}`);
  });
  run(watch, "add <package-name>", "Add a package to the watchlist", async (engine, name: string) => {
    if (!(await engine.checkPackage(name)).exists) return fail(t("watch.add.notFound", { name }));
    await engine.addToWatchlist(name);
    console.log(t("watch.add.added", { name }));
  });
  run(watch, "remove <package-name>", "Remove a package from the watchlist", async (engine, name: string) => {
    await engine.removeFromWatchlist(name);
    console.log(t("watch.remove.removed", { name }));
  });
  run(program, "refresh [package-name]", "Refresh one or all watched packages from the registry", async (engine, name?: string) => {
    if (name) return await engine.refreshPackage(name) ? console.log(t("refresh.single", { name })) : fail(t("refresh.failed", { name }));
    let ok = true;
    for (const pkg of await engine.getWatchlist()) if (!await engine.refreshPackage(pkg)) ok = false;
    if (ok) console.log(t("refresh.all"));
    else fail(t("refresh.failedAll"));
  });

  const settings = program.command("settings").description("Read and write engine settings");
  run(settings, "get <key>", "Read a setting value", async (engine, key: string) => {
    const value = await engine.getSetting(key);
    if (value === null) return fail(t("settings.notSet", { key }));
    console.log(value);
  });
  run(settings, "set <key> <value>", "Write a setting value", async (engine, key: string, value: string) => {
    await engine.setSetting(key, value);
    console.log(t("settings.set", { key, value }));
  });
  run(program, "lang [locale]", "Get or set the output language (en, zh)", async (engine, locale?: string) => {
    if (!locale) return console.log(t("lang.current", { lang: getLocale() }));
    const lang = locale.toLowerCase();
    if (lang !== "en" && lang !== "zh") return fail(t("lang.unknown", { locale }));
    await engine.setSetting("lang", lang);
    setLocale(lang);
    console.log(t("lang.set", { lang }));
  });

  const rules = program.command("rules").description("Manage scan rules and plugins");
  run(rules, "list", "List all registered scan rules with their effective status", (engine, flags: { json?: boolean }) => {
    const list = engine.listRules();
    if (json(flags.json)) return console.log(JSON.stringify(list, null, 2));
    if (!list.length) return console.log(t("rules.list.empty"));
    for (const d of list) console.log(`[${d.enabled ? "enabled" : "disabled"}] ${d.id} (${d.source}, ${d.severity}) — ${d.name}`);
  }).option("-j, --json", "Output raw JSON");
  for (const verb of ["Enable", "Disable"]) {
    run(rules, verb.toLowerCase() + " <rule-id>", verb + " a scan rule (persisted)", (engine, ruleId: string) => {
      engine.setRuleEnabled(ruleId, verb === "Enable");
      console.log(t(verb === "Enable" ? "rules.enabled" : "rules.disabled", { ruleId }));
    });
  }
  const values: string[] = Object.values(Severity);
  rules.command("severity <rule-id> <severity>").description(`Override a rule's severity (${values.join(" / ")})`)
    .action((ruleId: string, severity: string) => {
      if (!values.includes(severity)) return fail(t("rules.severityUnknown", { severity }));
      return withEngine(program, engine => {
        engine.setRuleSeverity(ruleId, severity as Severity);
        console.log(t("rules.severitySet", { ruleId, severity }));
      });
    });
}
