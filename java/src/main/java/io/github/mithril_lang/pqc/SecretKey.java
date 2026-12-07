package io.github.mithril_lang.pqc;

import java.util.Arrays;
import javax.security.auth.Destroyable;

/** A 32-byte X-Wing decapsulation seed. {@link #close()} / {@link #destroy()} overwrite it with zeros. */
public final class SecretKey implements Destroyable, AutoCloseable {
  private final byte[] bytes;
  private volatile boolean destroyed;

  public SecretKey(byte[] bytes) {
    if (bytes == null || bytes.length != MithrilPqc.SECRET_KEY_LENGTH) {
      throw new MpqcException("invalid_key", "secret key must be 32 bytes");
    }
    this.bytes = bytes.clone();
  }

  /** A copy of the raw bytes. The caller should zero the copy when done. */
  public byte[] toBytes() {
    return raw().clone();
  }

  byte[] raw() {
    if (destroyed) throw new IllegalStateException("secret key destroyed");
    return bytes;
  }

  public byte[] publicKey() {
    return MithrilPqc.publicKeyFromSecretKey(this);
  }

  @Override
  public void destroy() {
    Arrays.fill(bytes, (byte) 0);
    destroyed = true;
  }

  @Override
  public boolean isDestroyed() {
    return destroyed;
  }

  @Override
  public void close() {
    destroy();
  }

  @Override
  public String toString() {
    return "SecretKey(..)";
  }
}
