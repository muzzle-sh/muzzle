# Template for muzzle-sh/homebrew-tap (REL-INST-001). The release workflow fills in the
# version and checksums and opens a PR against the tap. It installs the signed, notarized
# release binary, never a source build.
class Muzzle < Formula
  desc "Sandbox for local AI coding agents: containment, credential injection, audit"
  homepage "https://github.com/muzzle-sh/muzzle"
  version "@VERSION@"
  license "Apache-2.0"

  on_macos do
    url "https://github.com/muzzle-sh/muzzle/releases/download/v@VERSION@/muzzle-universal2-apple-darwin.tar.gz"
    sha256 "@SHA_MAC@"
  end

  on_linux do
    on_intel do
      url "https://github.com/muzzle-sh/muzzle/releases/download/v@VERSION@/muzzle-x86_64-unknown-linux-musl.tar.gz"
      sha256 "@SHA_LINUX_X86_64@"
    end
    on_arm do
      url "https://github.com/muzzle-sh/muzzle/releases/download/v@VERSION@/muzzle-aarch64-unknown-linux-musl.tar.gz"
      sha256 "@SHA_LINUX_AARCH64@"
    end
  end

  def install
    bin.install "muzzle"
    doc.install "LICENSE", "NOTICE", "THIRD_PARTY_LICENSES.html"
  end

  test do
    assert_match "muzzle #{version}", shell_output("#{bin}/muzzle version")
  end
end
