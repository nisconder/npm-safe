import { appendFileSync } from "node:fs";

const packages = JSON.parse(process.env.NPM_SAFE_TEST_REGISTRY);
const requestLog = process.env.NPM_SAFE_TEST_REQUEST_LOG;

globalThis.fetch = async (input) => {
  const url = new URL(input instanceof Request ? input.url : input);
  if (url.origin !== "https://registry.npmjs.org") {
    throw new Error(`Unexpected offline test request: ${url}`);
  }
  const name = decodeURIComponent(url.pathname.slice(1));
  if (requestLog) appendFileSync(requestLog, JSON.stringify({ name, at: Date.now() }) + "\n");
  if (!Object.hasOwn(packages, name)) return Response.json({}, { status: 404 });
  return Response.json(packages[name]);
};
