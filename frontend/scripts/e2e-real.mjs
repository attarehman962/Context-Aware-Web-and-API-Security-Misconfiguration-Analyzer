import { spawn } from "node:child_process";

const env = {
  ...process.env,
  E2E_REAL_STACK: "1",
  E2E_PORT: process.env.E2E_PORT ?? "3000",
  NEXT_PUBLIC_API_URL: process.env.E2E_API_URL ?? "http://localhost:8000",
  NEXT_PUBLIC_USE_MOCK: "false",
};

const child = spawn("npx", ["playwright", "test", ...process.argv.slice(2)], {
  env,
  stdio: "inherit",
  shell: process.platform === "win32",
});
child.on("exit", (code) => process.exit(code ?? 1));
