class QuorumproofVerify < Formula
  include Language::Python::Virtualenv

  desc "Offline SHA-256 release evidence verifier and .NET vs SQL rounding CLI"
  homepage "https://quorumproof.com/docs/"
  url "https://github.com/Quorum-Proof/quorumproof-verify/archive/refs/tags/v0.1.0.tar.gz"
  sha256 "dad3b702f5caacea4d922f68977304da967095bd1729efbe7a0c1a8971ad7ecf"
  license "MIT"

  depends_on "python@3.12"

  def install
    virtualenv_install_with_resources
  end

  def caveats
    <<~EOS
      This Homebrew formula installs the zero-dependency stdlib SHA-256 verifier
      and .NET vs SQL rounding audit CLI inside Homebrew's isolated virtualenv.
      Ed25519 signature verification is not enabled in the Homebrew binary.
      To enable Ed25519 verification, install into a separate virtualenv and
      invoke that environment's CLI directly:
        #{Formula["python@3.12"].opt_bin}/python3.12 -m venv ~/.venvs/quorumproof-verify
        ~/.venvs/quorumproof-verify/bin/pip install 'quorumproof-verify[cryptography] @ https://github.com/Quorum-Proof/quorumproof-verify/archive/refs/tags/v0.1.0.tar.gz'
        ~/.venvs/quorumproof-verify/bin/quorumproof-verify --help
    EOS
  end

  test do
    assert_match "quorumproof-verify", shell_output("#{bin}/quorumproof-verify --help")
  end
end
