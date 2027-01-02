class AgentHarnessKit < Formula
  desc "Deprecated alias for ShearPin (use Formula/shearpin.rb instead)"
  homepage "https://github.com/ranveerd11/shearpin"
  head "https://github.com/ranveerd11/shearpin.git", branch: "main"
  license "Apache-2.0"

  deprecate! date: "2027-01-02", because: "renamed to shearpin (brew install ranveerd11/tap/shearpin)"

  depends_on "python@3.13"

  def install
    libexec.install "harness_kit", "core", "targets", "install.sh", "verify-machine.sh", "versions.lock", "pyproject.toml"
    (bin/"harness-kit").write <<~EOS
      #!/usr/bin/env bash
      set -euo pipefail
      export PYTHONPATH="#{libexec}${PYTHONPATH:+:$PYTHONPATH}"
      export SHEARPIN_BUNDLE_ROOT="#{libexec}"
      exec "#{Formula["python@3.13"].opt_bin}/python3.13" -m harness_kit.cli "$@"
    EOS
    chmod 0755, bin/"harness-kit"
  end

  test do
    assert_match "shearpin", shell_output("#{bin}/harness-kit --version")
  end
end
