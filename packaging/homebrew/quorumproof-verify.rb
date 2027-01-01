class QuorumproofVerify < Formula
  include Language::Python::Virtualenv

  desc "Offline SHA-256 release evidence verifier and .NET vs SQL rounding CLI"
  homepage "https://quorumproof.com/docs/"
  url "https://github.com/Quorum-Proof/quorumproof-verify/archive/refs/tags/v0.2.0.tar.gz"
  sha256 "ccf7d1400fc5022dbc78b5d84a8aa82728f386e2276f4eaddbdad89bb1b237ba"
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
        ~/.venvs/quorumproof-verify/bin/pip install 'quorumproof-verify[cryptography] @ https://github.com/Quorum-Proof/quorumproof-verify/archive/refs/tags/v0.2.0.tar.gz'
        ~/.venvs/quorumproof-verify/bin/quorumproof-verify --help
    EOS
  end

  test do
    assert_match "quorumproof-verify", shell_output("#{bin}/quorumproof-verify --help")
  end
end
