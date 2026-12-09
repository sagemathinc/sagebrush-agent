// The host's own Python environment for its kernel (design §7, "requires"), made without root and without any Python
// already on the machine: a pinned uv (sha256-checked), a uv-managed CPython, and the pinned sagebrush wheel
// (sha256-checked), all under $XDG_DATA_HOME/sagebrush-host. The kernel is then `<env>/bin/python -m
// sagebrush.remote.fd`, the same CPython fd kernel a GPU machine runs.
import { createHash } from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  existsSync,
  mkdirSync,
  readFileSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";

/** What the environment is made of, pinned (the wheel is the GPU agent's pin, sagebrush-gpu pins.json). */
export const PYTHON_ENV_PINS = Object.freeze({
  uv: {
    version: "0.11.25",
    url: "https://github.com/astral-sh/uv/releases/download/0.11.25/uv-x86_64-unknown-linux-gnu.tar.gz",
    sha256: "1db18b5e76fa645a7f3865773139bdec8e2d46adbdbb35e7410b34fa8015ccd2",
    member: "uv-x86_64-unknown-linux-gnu/uv",
  },
  python: "3.12",
  wheel: {
    version: "0.10.6",
    url: "https://github.com/sagemathinc/sagebrush/releases/download/wheel-dev-e49ff72f86a6/sagebrush-0.10.6-cp310-abi3-manylinux_2_28_x86_64.whl",
    sha256: "fe29410fa1b75bddfd8561384dfb724b31637252fbea38ce85349b26377d4ea7",
  },
});

export interface PythonEnv {
  /** The kernel command for host.json's kernel_cmd. */
  kernelCommand: string[];
}

const dataDir = () =>
  join(
    process.env.XDG_DATA_HOME || join(homedir(), ".local", "share"),
    "sagebrush-host",
  );

async function download(url: string, sha256: string, target: string) {
  const response = await fetch(url, {
    headers: { "user-agent": "sagebrush-host" },
  });
  if (!response.ok)
    throw new Error(`downloading ${url}: HTTP ${response.status}`);
  const bytes = Buffer.from(await response.arrayBuffer());
  const actual = createHash("sha256").update(bytes).digest("hex");
  if (actual !== sha256)
    throw new Error(`downloading ${url}: sha256 ${actual}, expected ${sha256}`);
  writeFileSync(`${target}.part`, bytes, { mode: 0o644 });
  renameSync(`${target}.part`, target);
}

function run(command: string[], env: Record<string, string>) {
  const result = spawnSync(command[0], command.slice(1), {
    env: { ...process.env, ...env },
    encoding: "utf8",
  });
  if (result.status !== 0) {
    throw new Error(
      `${command.slice(0, 3).join(" ")} failed: ${(result.stderr || result.stdout || String(result.error ?? "")).trim().slice(-400)}`,
    );
  }
}

/**
 * The environment, made on first use (a minute or so: about 60 MB of downloads) and reused after: a marker file names
 * the pins it was made from, so a change of pin makes it again. `say` hears one line per step. Throws on any failure.
 */
export async function ensurePythonEnv(
  say: (line: string) => void,
): Promise<PythonEnv> {
  if (process.platform !== "linux" || process.arch !== "x64")
    throw new Error(
      "the kernel's Python environment is made on Linux x86-64 only, for now",
    );
  const pins = PYTHON_ENV_PINS;
  const base = dataDir();
  const envDir = join(base, "env");
  const marker = join(envDir, ".sagebrush-host-pins.json");
  const wanted = JSON.stringify(pins);
  const python = join(envDir, "bin", "python");
  const kernelCommand = [python, "-m", "sagebrush.remote.fd"];
  if (
    existsSync(marker) &&
    readFileSync(marker, "utf8") === wanted &&
    existsSync(python)
  )
    return { kernelCommand };

  mkdirSync(base, { recursive: true, mode: 0o700 });
  const toolsDir = join(base, "tools", `uv-${pins.uv.version}`);
  const uv = join(toolsDir, "uv");
  // (uv's own state stays in our directory: its cache and the Python it installs, never the person's)
  const uvEnv = {
    UV_CACHE_DIR: join(base, "uv-cache"),
    UV_PYTHON_INSTALL_DIR: join(base, "python"),
    UV_NO_CONFIG: "1",
    // (always uv's own CPython build, never one that happens to be on the machine: every host runs the same Python)
    UV_PYTHON_PREFERENCE: "only-managed",
  };
  if (!existsSync(uv)) {
    say(`Setting up the Python kernel (once): fetching uv ${pins.uv.version}…`);
    mkdirSync(toolsDir, { recursive: true });
    const archive = join(toolsDir, "uv.tar.gz");
    await download(pins.uv.url, pins.uv.sha256, archive);
    run(
      [
        "tar",
        "-xzf",
        archive,
        "-C",
        toolsDir,
        "--strip-components=1",
        pins.uv.member,
      ],
      {},
    );
    rmSync(archive, { force: true });
  }
  say(
    `Setting up the Python kernel (once): Python ${pins.python} and sagebrush ${pins.wheel.version}…`,
  );
  const wheel = join(
    base,
    pins.wheel.url.slice(pins.wheel.url.lastIndexOf("/") + 1),
  );
  if (!existsSync(wheel))
    await download(pins.wheel.url, pins.wheel.sha256, wheel);
  rmSync(envDir, { recursive: true, force: true });
  run([uv, "venv", "--quiet", "--python", pins.python, envDir], uvEnv);
  run([uv, "pip", "install", "--quiet", "--python", python, wheel], uvEnv);
  writeFileSync(marker, wanted);
  say("The Python kernel is ready.");
  return { kernelCommand };
}
