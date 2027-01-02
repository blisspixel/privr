# Written by packaging/generate.sh. Do not edit by hand.
class Privr < Formula
  desc "Privacy-first settings audit, drift detection, remediation and rollback"
  homepage "https://github.com/blisspixel/privr"
  version "0.20.0"
  license "Apache-2.0"

  on_macos do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.20.0/privr-0.20.0-aarch64-apple-darwin.tar.gz"
      sha256 "4ab9f8b39cf7696352e3c855c5b48be7d900be77e70d928dad82ff55d42f3df7"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.20.0/privr-0.20.0-x86_64-apple-darwin.tar.gz"
      sha256 "adf121230ede6c695bca62d6dae15a160731537d479b078de0e9958ede83c982"
    end
  end

  on_linux do
    on_arm do
      url "https://github.com/blisspixel/privr/releases/download/v0.20.0/privr-0.20.0-aarch64-unknown-linux-musl.tar.gz"
      sha256 "0d203d1668a2993eb777619bbe1702b4b733f397dd6e5a694186e8a12dcadd44"
    end
    on_intel do
      url "https://github.com/blisspixel/privr/releases/download/v0.20.0/privr-0.20.0-x86_64-unknown-linux-musl.tar.gz"
      sha256 "c5399dab84a648d08732c7e4590e299c4c3194a6aea1721b430b9cb06d24433d"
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
