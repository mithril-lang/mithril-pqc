package io.github.mithril_lang.pqc;

/** A key pair: 32-byte secret key and 1216-byte public key. */
public final class KeyPair {
  private final SecretKey secretKey;
  private final byte[] publicKey;

  KeyPair(SecretKey secretKey, byte[] publicKey) {
    this.secretKey = secretKey;
    this.publicKey = publicKey;
  }

  public SecretKey secretKey() {
    return secretKey;
  }

  public byte[] publicKey() {
    return publicKey.clone();
  }
}
