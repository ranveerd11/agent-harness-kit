class AgentHarnessKit < Formula
  desc "Cross-platform 4-tier engineering harness and fail-closed safety guardrails for AI coding agents"
  homepage "https://github.com/ranveerd11/agent-harness-kit"
  head "https://github.com/ranveerd11/agent-harness-kit.git", branch: "main"
  license "Apache-2.0"

  depends_on "python@3.13"

  def install
    libexec.install "harness_kit", "core", "targets", "install.sh", "verify-machine.sh", "versions.lock", "pyproject.toml"
    (bin/"harness-kit").write <<~EOS
      #!/usr/bin/env bash
      set -euo pipefail
      export PYTHONPATH="#{libexec}${PYTHONPATH:+:$PYTHONPATH}"
      export HARNESS_KIT_BUNDLE_ROOT="#{libexec}"
      exec "#{Formula["python@3.13"].opt_bin}/python3" -m harness_kit.cli "$@"
    EOS
    chmod 0755, bin/"harness-kit"
  end

  test do
    assert_match "agent-harness-kit", shell_output("#{bin}/harness-kit --version")
  end
end
