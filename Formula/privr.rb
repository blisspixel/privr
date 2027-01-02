# Written by packaging/generate.sh. Do not edit by hand.
class Privr < Formula
  desc "Privacy-first settings audit, drift detection, remediation and rollback"
  homepage "https://github.com/blisspixel/privr"
  version "0.19.1"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.1/privr-0.19.1-aarch64-apple-darwin.tar.gz"
      sha256 "7b20c5a3ecbf19f76e11c1d120b6c80c6b228fd07fc20eab95a6815c1f7ff522"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.1/privr-0.19.1-x86_64-apple-darwin.tar.gz"
      sha256 "f9f51e6e4a8faaa28b68e3345911a4010ee0b73baa2ac487e33d988ae071c05b"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.1/privr-0.19.1-aarch64-unknown-linux-musl.tar.gz"
      sha256 "b7e6cf4abdd4dba6f2b2b1ee15dfd83806806ed36d55e2062adbb2d29e9add9f"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.19.1/privr-0.19.1-x86_64-unknown-linux-musl.tar.gz"
      sha256 "672666a25763596428bd3b27b77f69b3de66349ebc98658fad42e7c47b76c524"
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
