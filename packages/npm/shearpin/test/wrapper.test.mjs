import assert from "node:assert/strict";
import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import test from "node:test";
import { fileURLToPath } from "node:url";

import { runCli, assertAllowedUrl } from "../lib/runner.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..", "..", "..");

function buildFreshWheel(outDir) {
  fs.mkdirSync(outDir, { recursive: true });
  const filename = "shearpin-0.3.0-py3-none-any.whl";
  const fullPath = path.join(outDir, filename);
  const pyPack = [
    "import os, sys, zipfile",
    "from pathlib import Path",
    "repo, out_whl = Path(sys.argv[1]), Path(sys.argv[2])",
    "with zipfile.ZipFile(out_whl, 'w', compression=zipfile.ZIP_DEFLATED) as zf:",
    "    for f in ('harness_kit/__init__.py', 'harness_kit/cli.py'):",
    "        zf.write(repo / f, f)",
    "    for f in ('install.sh', 'verify-machine.sh', 'versions.lock'):",
    "        zf.write(repo / f, 'harness_kit/_bundle/' + f)",
    "    for sub in ('core', 'targets'):",
    "        for p in sorted((repo / sub).rglob('*')):",
    "            if p.is_file() and '__pycache__' not in p.parts and p.suffix != '.pyc' and p.name != '.DS_Store':",
    "                zf.write(p, 'harness_kit/_bundle/' + p.relative_to(repo).as_posix())",
  ].join("\n");
  const proc = spawnSync("python3", ["-c", pyPack, REPO_ROOT, fullPath], {
    cwd: REPO_ROOT,
    encoding: "utf8",
    shell: false,
  });
  assert.equal(proc.status, 0, `python3 wheel pack failed: ${proc.stderr}`);
  const sha = crypto.createHash("sha256").update(fs.readFileSync(fullPath)).digest("hex");
  return { fullPath, filename, sha };
}

function startServer(handler) {
  return new Promise((resolve) => {
    const srv = http.createServer(handler);
    srv.listen(0, "127.0.0.1", () => {
      const addr = srv.address();
      resolve({ srv, port: addr.port });
    });
  });
}

test("verified wheel downloads, verifies SHA-256, runs --version, and never shell-evaluates argv", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shearpin-npm-ok-"));
  try {
    const { fullPath, filename, sha } = buildFreshWheel(path.join(tmp, "dist"));
    const bytes = fs.readFileSync(fullPath);

    const { srv, port } = await startServer((req, res) => {
      res.writeHead(200, { "Content-Type": "application/octet-stream", "Content-Length": String(bytes.length) });
      res.end(bytes);
    });

    try {
      const opts = {
        cacheDir: path.join(tmp, "cache"),
        allowInsecureLocalTest: true,
        capture: true,
        manifest: {
          version: "0.3.0",
          wheel_filename: filename,
          wheel_url: `http://127.0.0.1:${port}/${filename}`,
          wheel_sha256: sha,
          max_bytes: 10485760,
          allowed_hosts: ["github.com"],
        },
      };
      const rc = await runCli(["--version"], opts);
      assert.equal(rc, 0, `Expected exit 0, stderr=${opts.captured?.stderr}`);
      assert.match(opts.captured.stdout, /shearpin 0\.3\.0/);

      // Shell metacharacter injection check: marker file must NOT be created
      const marker = path.join(tmp, "shell-pwned");
      const opts2 = { ...opts, capture: true };
      await runCli([`$(touch ${marker})`], opts2);
      assert.equal(fs.existsSync(marker), false, "Shell metacharacter was evaluated!");
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("tampered SHA-256 fails closed and leaves no cached wheel", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shearpin-npm-tamper-"));
  try {
    const payload = Buffer.from("tampered-wheel-bytes");
    const { srv, port } = await startServer((req, res) => {
      res.writeHead(200, { "Content-Length": String(payload.length) });
      res.end(payload);
    });
    try {
      const cacheDir = path.join(tmp, "cache");
      const opts = {
        cacheDir,
        allowInsecureLocalTest: true,
        capture: true,
        manifest: {
          version: "0.3.0",
          wheel_filename: "shearpin-0.3.0-py3-none-any.whl",
          wheel_url: `http://127.0.0.1:${port}/shearpin.whl`,
          wheel_sha256: "a".repeat(64),
          max_bytes: 10485760,
          allowed_hosts: ["github.com"],
        },
      };
      const rc = await runCli(["--version"], opts);
      assert.notEqual(rc, 0);
      assert.match(opts.captured.stderr, /SHA-256 mismatch/);
      assert.equal(fs.existsSync(path.join(cacheDir, "0.3.0", "shearpin-0.3.0-py3-none-any.whl")), false);
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("truncated HTTP download fails closed", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shearpin-npm-trunc-"));
  try {
    const { srv, port } = await startServer((req, res) => {
      res.writeHead(200, { "Content-Length": "1000" });
      res.write("short");
      res.socket.destroy();
    });
    try {
      const opts = {
        cacheDir: path.join(tmp, "cache"),
        allowInsecureLocalTest: true,
        capture: true,
        manifest: {
          version: "0.3.0",
          wheel_filename: "shearpin-0.3.0-py3-none-any.whl",
          wheel_url: `http://127.0.0.1:${port}/shearpin.whl`,
          wheel_sha256: "b".repeat(64),
          max_bytes: 10485760,
          allowed_hosts: ["github.com"],
        },
      };
      const rc = await runCli(["--version"], opts);
      assert.notEqual(rc, 0);
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("non-HTTPS and non-allowlisted redirect hosts fail closed", async () => {
  assert.throws(() => assertAllowedUrl("http://github.com/x.whl", ["github.com"]), /non-HTTPS/);
  assert.throws(() => assertAllowedUrl("https://evil.example.com/x.whl", ["github.com"]), /non-allowlisted/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shearpin-npm-redir-"));
  try {
    const { srv, port } = await startServer((req, res) => {
      res.writeHead(302, { Location: "https://evil.example.com/shearpin.whl" });
      res.end();
    });
    try {
      const opts = {
        cacheDir: path.join(tmp, "cache"),
        allowInsecureLocalTest: true,
        capture: true,
        manifest: {
          version: "0.3.0",
          wheel_filename: "shearpin-0.3.0-py3-none-any.whl",
          wheel_url: `http://127.0.0.1:${port}/shearpin.whl`,
          wheel_sha256: "c".repeat(64),
          max_bytes: 10485760,
          allowed_hosts: ["github.com"],
        },
      };
      const rc = await runCli(["--version"], opts);
      assert.notEqual(rc, 0);
      assert.match(opts.captured.stderr, /non-allowlisted/);
    } finally {
      srv.close();
    }
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("offline unreachable URL fails closed with non-zero exit", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "shearpin-npm-offline-"));
  try {
    const opts = {
      cacheDir: path.join(tmp, "cache"),
      allowInsecureLocalTest: true,
      capture: true,
      manifest: {
        version: "0.3.0",
        wheel_filename: "shearpin-0.3.0-py3-none-any.whl",
        wheel_url: "http://127.0.0.1:1/unreachable.whl",
        wheel_sha256: "d".repeat(64),
        max_bytes: 10485760,
        allowed_hosts: ["github.com"],
      },
    };
    const rc = await runCli(["--version"], opts);
    assert.notEqual(rc, 0);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
