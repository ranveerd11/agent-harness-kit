import { describe, expect, it } from 'vitest';
import {
  buildInstallCommand,
  buildModelsEnvSnippet,
  buildSetupProjectCommand,
  buildVerifyCommand,
  buildZeroCloneCommand,
  sanitizeShellValue,
} from '../provisionBuilder';

describe('provisionBuilder', () => {
  it('builds deterministic install.sh and verify-machine.sh commands', () => {
    const cmd = buildInstallCommand({
      targets: ['claude-code', 'antigravity'],
      dryRun: true,
      installMcp: true,
      installContextMode: true,
    });
    expect(cmd).toBe(
      './install.sh --target claude-code,antigravity --dry-run --install-mcp --install-context-mode'
    );

    const verify = buildVerifyCommand({
      targets: ['claude-code', 'antigravity'],
      skipLive: true,
      skipTests: false,
    });
    expect(verify).toBe('./verify-machine.sh --target claude-code,antigravity --skip-live');
  });

  it('defaults to --target auto when no targets are selected', () => {
    expect(
      buildInstallCommand({
        targets: [],
        dryRun: false,
        installMcp: false,
        installContextMode: false,
      })
    ).toBe('./install.sh --target auto');
  });

  it('safely quotes project paths and rejects shell injection metacharacters', () => {
    expect(sanitizeShellValue('/path/to/my-repo')).toBe('/path/to/my-repo');
    expect(sanitizeShellValue('repo; rm -rf /')).toBeNull();
    expect(sanitizeShellValue('repo$(whoami)')).toBeNull();

    const setup = buildSetupProjectCommand('universal', '/workspace/my-app', true);
    expect(setup).toContain('shearpin init-repo');
    expect(setup).toContain('--target universal');
    expect(setup).toContain('--dry-run');
    expect(setup).toContain("'/workspace/my-app'");
  });

  it('renders models.env with safe cross-vendor advisor selection', () => {
    const snippet = buildModelsEnvSnippet('claude-code', 'codex');
    expect(snippet).toContain('SCOUT_MODEL_ID=');
    expect(snippet).toContain('CROSS_VENDOR_ADVISOR_CMD="codex exec --sandbox read-only"');

    const agySnippet = buildModelsEnvSnippet('antigravity', 'none');
    expect(agySnippet).toContain('models.agy.env');
    expect(agySnippet).not.toContain('CROSS_VENDOR_ADVISOR_CMD');

    const verifySkip = buildVerifyCommand({ targets: [], skipLive: false, skipTests: true });
    expect(verifySkip).toBe('./verify-machine.sh --target auto --skip-tests');

    const uvxCmd = buildZeroCloneCommand({
      targets: ['grok-build', 'copilot'],
      dryRun: true,
      installMcp: false,
      installContextMode: false,
      withSandbox: true,
      withWorkflowSkills: true,
    });
    expect(uvxCmd).toContain('uvx shearpin install --target grok-build,copilot --dry-run --with-sandbox --with-workflow-skills');
    expect(uvxCmd).toContain('uvx shearpin doctor --target grok-build,copilot');
    expect(uvxCmd).toContain('brew install ranveerd11/tap/shearpin');
    expect(uvxCmd).toContain('npx shearpin install');
  });
});
