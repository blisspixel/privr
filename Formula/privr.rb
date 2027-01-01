# Written by packaging/generate.sh. Do not edit by hand.
class Privr < Formula
  desc "Privacy-first settings audit, drift detection, remediation and rollback"
  homepage "https://github.com/blisspixel/privr"
  version "0.18.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.18.0/privr-0.18.0-aarch64-apple-darwin.tar.gz"
      sha256 "21bfcd9cf9ad2f56032f2adacf297f6f83916131c1fe08e39896a1bc3d693790"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.18.0/privr-0.18.0-x86_64-apple-darwin.tar.gz"
      sha256 "814ba93f51512d01d805aa9e557e3f050cbbaa37f13223b4047906c356ee72cd"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.18.0/privr-0.18.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "bf88742471d4fe972661a15c83e327848116c2ad11569327ba2b25a2195a1c42"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.18.0/privr-0.18.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "ea7802490748c5e6f3736472b58ed5046f5e6dbb53f442f3beb5fcc5bb053b93"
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
