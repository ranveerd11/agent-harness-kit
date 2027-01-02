import crypto from "node:crypto";
import fs from "node:fs";
import https from "node:https";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const DEFAULT_CHECKSUMS_PATH = path.resolve(__dirname, "..", "checksums.json");
const MAX_REDIRECTS = 5;
const HEX_SHA256_RE = /^[0-9a-f]{64}$/;

export function loadChecksums(checksumsPath = DEFAULT_CHECKSUMS_PATH) {
  const raw = fs.readFileSync(checksumsPath, "utf8");
  const data = JSON.parse(raw);
  if (!data || typeof data !== "object") {
    throw new Error("Invalid checksums.json manifest.");
  }
  if (!HEX_SHA256_RE.test(String(data.wheel_sha256 || ""))) {
    throw new Error("checksums.json wheel_sha256 must be a 64-char lowercase hex digest.");
  }
  if (!data.version || !data.wheel_filename || !data.wheel_url) {
    throw new Error("checksums.json missing required release metadata.");
  }
  return data;
}

export function sha256File(filePath) {
  const hash = crypto.createHash("sha256");
  const data = fs.readFileSync(filePath);
  hash.update(data);
  return hash.digest("hex");
}

export function assertAllowedUrl(rawUrl, allowedHosts, { allowInsecureLocalTest = false } = {}) {
  let parsed;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error(`Invalid download URL: ${rawUrl}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (parsed.protocol === "https:") {
    if (!allowedHosts.includes(host)) {
      throw new Error(`Refusing download from non-allowlisted host '${host}'.`);
    }
    return parsed;
  }
  if (allowInsecureLocalTest && parsed.protocol === "http:" && (host === "127.0.0.1" || host === "localhost")) {
    return parsed;
  }
  throw new Error(`Refusing non-HTTPS download URL: ${rawUrl}`);
}

export function downloadVerifiedWheel({
  url,
  expectedSha256,
  allowedHosts,
  destPath,
  maxBytes = 10485760,
  allowInsecureLocalTest = false,
}) {
  return new Promise((resolve, reject) => {
    const destDir = path.dirname(destPath);
    fs.mkdirSync(destDir, { recursive: true, mode: 0o700 });
    const tmpDir = fs.mkdtempSync(path.join(destDir, ".tmp-shearpin-"));
    fs.chmodSync(tmpDir, 0o700);
    const tmpFile = path.join(tmpDir, "download.whl");

    const cleanup = () => {
      try {
        fs.rmSync(tmpDir, { recursive: true, force: true });
      } catch {
        // best-effort cleanup
      }
    };

    const fetchUrl = (targetUrl, redirectCount) => {
      if (redirectCount > MAX_REDIRECTS) {
        cleanup();
        reject(new Error(`Exceeded maximum redirects (${MAX_REDIRECTS}).`));
        return;
      }
      let parsed;
      try {
        parsed = assertAllowedUrl(targetUrl, allowedHosts, { allowInsecureLocalTest });
      } catch (err) {
        cleanup();
        reject(err);
        return;
      }

      const client = parsed.protocol === "https:" ? https : http;
      const req = client.get(
        parsed,
        {
          headers: { "User-Agent": "shearpin-npm-launcher" },
          timeout: 20000,
        },
        (res) => {
          const status = res.statusCode || 0;
          if ([301, 302, 303, 307, 308].includes(status)) {
            const loc = res.headers.location;
            res.resume();
            if (!loc) {
              cleanup();
              reject(new Error(`Redirect (${status}) missing Location header.`));
              return;
            }
            const nextUrl = new URL(loc, parsed).toString();
            fetchUrl(nextUrl, redirectCount + 1);
            return;
          }
          if (status !== 200) {
            res.resume();
            cleanup();
            reject(new Error(`Download failed with HTTP ${status} for ${targetUrl}.`));
            return;
          }

          const contentLength = res.headers["content-length"] ? Number(res.headers["content-length"]) : null;
          if (contentLength !== null && Number.isFinite(contentLength) && contentLength > maxBytes) {
            res.destroy();
            cleanup();
            reject(new Error(`Download Content-Length (${contentLength}) exceeds cap (${maxBytes}).`));
            return;
          }

          const hash = crypto.createHash("sha256");
          const out = fs.createWriteStream(tmpFile, { mode: 0o600 });
          let totalBytes = 0;
          let aborted = false;

          const fail = (err) => {
            if (aborted) return;
            aborted = true;
            res.destroy();
            out.destroy();
            cleanup();
            reject(err);
          };

          res.on("data", (chunk) => {
            totalBytes += chunk.length;
            if (totalBytes > maxBytes) {
              fail(new Error(`Download exceeded maximum size cap (${maxBytes} bytes).`));
              return;
            }
            hash.update(chunk);
          });

          res.on("aborted", () => fail(new Error("Download connection aborted before completion.")));
          res.on("error", fail);
          out.on("error", fail);

          out.on("finish", () => {
            if (aborted) return;
            if (contentLength !== null && Number.isFinite(contentLength) && totalBytes !== contentLength) {
              cleanup();
              reject(new Error(`Truncated download: expected ${contentLength} bytes, got ${totalBytes}.`));
              return;
            }
            const actual = hash.digest("hex");
            if (actual !== expectedSha256) {
              cleanup();
              reject(
                new Error(
                  `Fail-closed SHA-256 mismatch for ShearPin wheel: expected ${expectedSha256}, got ${actual}.`
                )
              );
              return;
            }
            try {
              fs.renameSync(tmpFile, destPath);
              cleanup();
              resolve(destPath);
            } catch (err) {
              cleanup();
              reject(err);
            }
          });

          res.pipe(out);
        }
      );

      req.on("timeout", () => {
        req.destroy();
        cleanup();
        reject(new Error(`Timed out downloading ${targetUrl}.`));
      });
      req.on("error", (err) => {
        cleanup();
        reject(new Error(`Network error downloading ${targetUrl}: ${err.message}`));
      });
    };

    fetchUrl(url, 0);
  });
}

function findPythonBinary(overrideBin) {
  if (overrideBin) {
    return overrideBin;
  }
  for (const cand of ["python3", "python"]) {
    const chk = spawnSync(
      cand,
      ["-c", "import sys; raise SystemExit(0 if sys.version_info >= (3, 9) else 1)"],
      { stdio: "ignore", shell: false }
    );
    if (chk.status === 0) {
      return cand;
    }
  }
  throw new Error("Python >= 3.9 is required to run ShearPin; not found on PATH.");
}

function ensureExtractedWheel(pythonBin, wheelPath, extractDir) {
  const bundleMarker = path.join(extractDir, "harness_kit", "_bundle", "install.sh");
  if (fs.existsSync(bundleMarker)) {
    return extractDir;
  }
  const parent = path.dirname(extractDir);
  fs.mkdirSync(parent, { recursive: true, mode: 0o700 });
  const tmpExtract = fs.mkdtempSync(path.join(parent, ".tmp-extract-"));
  fs.chmodSync(tmpExtract, 0o700);
  const pyExtract = [
    "import os, sys, zipfile",
    "whl, dst = sys.argv[1], sys.argv[2]",
    "dst_real = os.path.realpath(dst)",
    "with zipfile.ZipFile(whl, 'r') as zf:",
    "    for info in zf.infolist():",
    "        out = os.path.realpath(os.path.join(dst_real, info.filename))",
    "        if out != dst_real and not out.startswith(dst_real + os.sep):",
    "            raise SystemExit('Refusing zip slip member: ' + info.filename)",
    "    zf.extractall(dst_real)",
  ].join("\n");

  const proc = spawnSync(pythonBin, ["-c", pyExtract, wheelPath, tmpExtract], {
    stdio: "pipe",
    encoding: "utf8",
    shell: false,
  });
  if (proc.status !== 0) {
    fs.rmSync(tmpExtract, { recursive: true, force: true });
    throw new Error(`Failed to extract verified wheel: ${proc.stderr || proc.stdout}`);
  }
  if (fs.existsSync(extractDir)) {
    fs.rmSync(extractDir, { recursive: true, force: true });
  }
  fs.renameSync(tmpExtract, extractDir);
  return extractDir;
}

export async function runCli(argv, options = {}) {
  try {
    const manifest = options.manifest || loadChecksums(options.checksumsPath);
    const cacheBase =
      options.cacheDir ||
      path.join(process.env.XDG_CACHE_HOME || path.join(os.homedir(), ".cache"), "shearpin", "npm-launcher");
    const verDir = path.join(cacheBase, manifest.version);
    const cachedWheel = path.join(verDir, manifest.wheel_filename);
    const extractDir = path.join(verDir, `site-${manifest.wheel_sha256.slice(0, 16)}`);

    fs.mkdirSync(verDir, { recursive: true, mode: 0o700 });

    let verifiedWheel = null;
    if (fs.existsSync(cachedWheel)) {
      const existingSha = sha256File(cachedWheel);
      if (existingSha === manifest.wheel_sha256) {
        verifiedWheel = cachedWheel;
      } else {
        fs.rmSync(cachedWheel, { force: true });
        throw new Error(
          `Cached wheel SHA-256 mismatch (removed poisoned file): expected ${manifest.wheel_sha256}, got ${existingSha}.`
        );
      }
    }

    if (!verifiedWheel) {
      if (options.localWheelPath) {
        const localSha = sha256File(options.localWheelPath);
        if (localSha !== manifest.wheel_sha256) {
          throw new Error(
            `Fail-closed SHA-256 mismatch for local wheel: expected ${manifest.wheel_sha256}, got ${localSha}.`
          );
        }
        fs.copyFileSync(options.localWheelPath, cachedWheel);
        fs.chmodSync(cachedWheel, 0o600);
        verifiedWheel = cachedWheel;
      } else {
        verifiedWheel = await downloadVerifiedWheel({
          url: manifest.wheel_url,
          expectedSha256: manifest.wheel_sha256,
          allowedHosts: manifest.allowed_hosts || [
            "github.com",
            "objects.githubusercontent.com",
            "release-assets.githubusercontent.com",
          ],
          destPath: cachedWheel,
          maxBytes: manifest.max_bytes || 10485760,
          allowInsecureLocalTest: Boolean(options.allowInsecureLocalTest),
        });
      }
    }

    const pythonBin = findPythonBinary(options.pythonBin);
    ensureExtractedWheel(pythonBin, verifiedWheel, extractDir);

    const env = {
      ...process.env,
      ...(options.env || {}),
      PYTHONPATH: extractDir,
      SHEARPIN_BUNDLE_ROOT: path.join(extractDir, "harness_kit", "_bundle"),
    };

    const proc = spawnSync(pythonBin, ["-m", "harness_kit.cli", ...argv], {
      stdio: options.capture ? "pipe" : "inherit",
      encoding: options.capture ? "utf8" : undefined,
      env,
      shell: false,
    });

    if (options.capture) {
      options.captured = { stdout: proc.stdout || "", stderr: proc.stderr || "", status: proc.status ?? 2 };
    }
    return proc.status ?? 2;
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (options.capture) {
      options.captured = { stdout: "", stderr: `Error: ${msg}\n`, status: 2 };
    } else {
      process.stderr.write(`Error: ${msg}\n`);
    }
    return 2;
  }
}
