class QuorumproofVerify < Formula
  include Language::Python::Virtualenv

  desc "Offline SHA-256/Ed25519 release evidence verifier and .NET vs SQL rounding CLI"
  homepage "https://quorumproof.com/docs/"
  url "https://github.com/Quorum-Proof/quorumproof-verify/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "dad3b702f5caacea4d922f68977304da967095bd1729efbe7a0c1a8971ad7ecf"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  test do
    output = shell_output("#{bin}/quorumproof-verify --help")
    assert_match "quorumproof-verify", output
  end
end
