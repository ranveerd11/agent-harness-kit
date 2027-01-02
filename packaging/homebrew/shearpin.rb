class Shearpin < Formula
  desc "Fail-closed runtime firewall, OS sandbox, and tamper-evident audit plane for AI coding agents"
  homepage "https://github.com/ranveerd11/shearpin"
  head "https://github.com/ranveerd11/shearpin.git", branch: "main"
  license "Apache-2.0"

  depends_on "python@3.13"

  def install
    libexec.install "harness_kit", "core", "targets", "install.sh", "verify-machine.sh", "versions.lock", "pyproject.toml"
    %w[shearpin harness-kit].each do |cmd_name|
      (bin/cmd_name).write <<~EOS
        #!/usr/bin/env bash
        set -euo pipefail
        export PYTHONPATH="#{libexec}${PYTHONPATH:+:$PYTHONPATH}"
        export SHEARPIN_BUNDLE_ROOT="#{libexec}"
        exec "#{Formula["python@3.13"].opt_bin}/python3.13" -m harness_kit.cli "$@"
      EOS
      chmod 0755, bin/cmd_name
    end
  end

  test do
    assert_match "shearpin", shell_output("#{bin}/shearpin --version")
    assert_match "shearpin", shell_output("#{bin}/harness-kit --version")
  end
end
