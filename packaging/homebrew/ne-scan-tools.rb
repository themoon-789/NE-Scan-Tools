# Homebrew Formula template for tap: themoon-789/homebrew-tap
# Install after publishing release & updating sha256:
#   brew tap themoon-789/tap
#   brew install ne-scan-tools

class NeScanTools < Formula
  desc "All-OS Pure-Python Network Security & Topology Toolkit"
  homepage "https://github.com/themoon-789/NE-Scan-Tools"
  url "https://github.com/themoon-789/NE-Scan-Tools/archive/refs/tags/v2.7.1.tar.gz"
  sha256 "REPLACE_WITH_TARBALL_SHA256_FROM_RELEASE"
  license "MIT"

  depends_on "python@3.12"

  def install
    libexec.install "main-all-os", "mac-os", "windows", "README.md", "LICENSE"
    (bin/"ne-scan").write <<~EOS
      #!/usr/bin/env bash
      exec "#{Formula["python@3.12"].opt_bin}/python3" "#{libexec}/main-all-os/app_launcher.py" "$@"
    EOS
    (bin/"ne-scan-cli").write <<~EOS
      #!/usr/bin/env bash
      exec "#{Formula["python@3.12"].opt_bin}/python3" "#{libexec}/main-all-os/main.py" "$@"
    EOS
  end

  test do
    assert_match "NE_Scan v", shell_output("#{bin}/ne-scan --version")
  end
end
