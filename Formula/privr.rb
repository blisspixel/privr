# Written by packaging/generate.sh. Do not edit by hand.
class Privr < Formula
  desc "Privacy-first settings audit, drift detection, remediation and rollback"
  homepage "https://github.com/blisspixel/privr"
  version "0.19.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.0/privr-0.19.0-aarch64-apple-darwin.tar.gz"
      sha256 "c15b0483b59493b2ebe9be37502cdb00c0dc451b0fa13e7b3dfdcc34b507e2bd"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.0/privr-0.19.0-x86_64-apple-darwin.tar.gz"
      sha256 "e720995538881c6e829f36746f15d8c39a3ba0a8f11d6017318b7135aeba09ea"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.0/privr-0.19.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "6f5ec3ac0f1e57c95a717a4899b2e4d48e06ec5eaa241a1f2d584fff7167cd97"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.0/privr-0.19.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "7d6e809156bdfc0ad093745e30c117524cde88fd647e63fa75d8344ed8d22c7f"
    end
  end

  def install
    bin.install "privr"
    man1.install "privr.1"
    generate_completions_from_executable(bin/"privr", "completions")
  end

  test do
    assert_equal "privr #{version}", shell_output("#{bin}/privr --version").strip
  end
end
