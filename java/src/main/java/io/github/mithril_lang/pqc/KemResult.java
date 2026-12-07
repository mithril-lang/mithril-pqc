package io.github.mithril_lang.pqc;

import java.util.Arrays;

/** Output of the X-Wing KEM layer. Call {@link #close()} to zero the shared secret. */
public final class KemResult implements AutoCloseable {
  private final byte[] kemCiphertext;
  private final byte[] sharedSecret;

  KemResult(byte[] kemCiphertext, byte[] sharedSecret) {
    this.kemCiphertext = kemCiphertext;
    this.sharedSecret = sharedSecret;
  }

  /** 1120-byte X-Wing ciphertext. */
  public byte[] kemCiphertext() {
    return kemCiphertext.clone();
  }

  /** 32-byte shared secret (a copy). */
  public byte[] sharedSecret() {
    return sharedSecret.clone();
  }

  @Override
  public void close() {
    Arrays.fill(sharedSecret, (byte) 0);
  }
}
