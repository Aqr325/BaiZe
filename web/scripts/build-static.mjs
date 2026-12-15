// Cross-platform entry point for the static export build.
//
// The old script was `NEXT_EXPORT=1 next build`, which is POSIX shell syntax:
// cmd.exe treats NEXT_EXPORT as a command and fails with
// "'NEXT_EXPORT' is not recognized as an internal or external command".
// Setting the variable in-process keeps Linux/macOS/Windows/CI identical.
import { spawnSync } from "node:child_process";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";

const webDir = resolve(dirname(fileURLToPath(import.meta.url)), "..");
process.env.NEXT_EXPORT = "1";

// Invoke Next's JS entry with the current Node binary. Going through
// node_modules/.bin/next(.cmd) needs a shell on Windows, and a workspace path
// containing spaces gets truncated by cmd.exe. argv-form avoids both.
const nextEntry = resolve(webDir, "node_modules", "next", "dist", "bin", "next");
const result = spawnSync(process.execPath, [nextEntry, "build"], {
  cwd: webDir,
  stdio: "inherit",
});
if (result.error) {
  console.error(result.error);
  process.exit(1);
}
process.exit(result.status ?? 1);
