# shearpin (npx launcher)

Zero-dependency, fail-closed `npx` launcher for [ShearPin](https://github.com/ranveerd11/shearpin).

## Usage

```bash
npx shearpin --version
npx shearpin doctor --target auto
npx shearpin install --target auto
npx shearpin scan .
```

## Security Model

- Zero npm runtime dependencies and zero `preinstall`/`postinstall` lifecycle scripts.
- Never executes an unverified ambient `shearpin` binary from `PATH`.
- Pins the exact release wheel version and SHA-256 checksum inside `checksums.json` within this npm package.
- Enforces HTTPS-only GitHub release hosts across redirects, a hard download byte cap, `0700` temporary directories, zip-slip protection, atomic cache promotion, and non-shell `argv` forwarding.
- Fails closed (exit `2`) on any checksum mismatch, truncated download, disallowed redirect, or offline cache miss.
