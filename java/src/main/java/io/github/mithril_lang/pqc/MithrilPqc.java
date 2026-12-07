package io.github.mithril_lang.pqc;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.bouncycastle.crypto.SecretWithEncapsulation;
import org.bouncycastle.crypto.digests.SHA256Digest;
import org.bouncycastle.crypto.digests.SHA3Digest;
import org.bouncycastle.crypto.digests.SHAKEDigest;
import org.bouncycastle.crypto.generators.HKDFBytesGenerator;
import org.bouncycastle.crypto.kems.MLKEMExtractor;
import org.bouncycastle.crypto.kems.MLKEMGenerator;
import org.bouncycastle.crypto.params.HKDFParameters;
import org.bouncycastle.crypto.params.MLKEMParameters;
import org.bouncycastle.crypto.params.MLKEMPrivateKeyParameters;
import org.bouncycastle.crypto.params.MLKEMPublicKeyParameters;
import org.bouncycastle.math.ec.rfc7748.X25519;

/**
 * mithril-pqc v1: hybrid post-quantum envelope encryption.
 *
 * <ul>
 *   <li>KEM: X-Wing (ML-KEM-768 + X25519, SHA3-256 combiner), via BouncyCastle
 *   <li>KDF: HKDF-SHA-256 (BouncyCastle) with mithril-pqc domain-separation labels
 *   <li>AEAD: AES-256-GCM via the JCA provider, key and nonce derived per envelope
 * </ul>
 *
 * <p>See SPEC.md in https://github.com/mithril-lang/mithril-pqc. No primitive is implemented here.
 */
public final class MithrilPqc {
  public static final String SPEC_VERSION = "1.0.0";
  public static final int VERSION = 0x01;
  public static final int ALG_ID = 0x01;
  public static final String ALG_NAME = "mpqc1-xwing768-hkdfsha256-aes256gcm";
  public static final int SECRET_KEY_LENGTH = 32;
  public static final int PUBLIC_KEY_LENGTH = 1216;
  public static final int KEM_CIPHERTEXT_LENGTH = 1120;
  public static final int KID_LENGTH = 16;
  public static final int HEADER_LENGTH = 2 + KID_LENGTH;
  public static final int TAG_LENGTH = 16;
  public static final int MAX_PLAINTEXT_LENGTH = 1 << 30;
  public static final int MAX_AAD_LENGTH = 1 << 30;

  private static final int MLKEM_EK = 1184;
  private static final int MLKEM_CT = 1088;
  private static final byte[] XWING_LABEL = {0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c};
  private static final byte[] HKDF_SALT = ascii("mithril-pqc/v1/hkdf-salt");
  private static final byte[] HKDF_INFO = ascii("mithril-pqc/v1/aead-key-nonce");
  private static final byte[] FP_LABEL = ascii("mithril-pqc/v1/fingerprint");
  private static final SecureRandom RANDOM = new SecureRandom();

  private MithrilPqc() {}

  private static byte[] ascii(String s) {
    return s.getBytes(StandardCharsets.US_ASCII);
  }

  private static byte[] concat(byte[]... parts) {
    int n = 0;
    for (byte[] p : parts) n += p.length;
    byte[] out = new byte[n];
    int o = 0;
    for (byte[] p : parts) {
      System.arraycopy(p, 0, out, o, p.length);
      o += p.length;
    }
    return out;
  }

  private static boolean isAllZero(byte[] b) {
    int acc = 0;
    for (byte x : b) acc |= x;
    return acc == 0;
  }

  /** Overwrite a buffer with zeros. The JVM may hold other copies; this is best effort. */
  public static void zeroize(byte[] b) {
    if (b != null) Arrays.fill(b, (byte) 0);
  }

  // ------------------------------------------------------------------ keys

  private static final class Expanded {
    final MLKEMPrivateKeyParameters dkM;
    final byte[] skX;
    final byte[] pkX;
    final byte[] pk;

    Expanded(SecretKey sk) {
      SHAKEDigest shake = new SHAKEDigest(256);
      byte[] seed = sk.raw();
      shake.update(seed, 0, seed.length);
      byte[] expanded = new byte[96];
      shake.doFinal(expanded, 0, 96);
      byte[] mlkemSeed = Arrays.copyOfRange(expanded, 0, 64);
      dkM = new MLKEMPrivateKeyParameters(MLKEMParameters.ml_kem_768, mlkemSeed);
      zeroize(mlkemSeed);
      skX = Arrays.copyOfRange(expanded, 64, 96);
      zeroize(expanded);
      pkX = new byte[32];
      X25519.scalarMultBase(skX, 0, pkX, 0);
      pk = concat(dkM.getPublicKey(), pkX);
    }

    void destroy() {
      dkM.destroy();
      zeroize(skX);
    }
  }

  /** Generate a key pair from {@link SecureRandom}. */
  public static KeyPair generateKeyPair() {
    byte[] seed = new byte[SECRET_KEY_LENGTH];
    RANDOM.nextBytes(seed);
    try {
      return generateKeyPair(seed);
    } finally {
      zeroize(seed);
    }
  }

  /** Deterministic key pair from a 32-byte seed (the secret key itself). */
  public static KeyPair generateKeyPair(byte[] seed) {
    SecretKey sk = new SecretKey(seed);
    return new KeyPair(sk, publicKeyFromSecretKey(sk));
  }

  public static byte[] publicKeyFromSecretKey(SecretKey sk) {
    Expanded e = new Expanded(sk);
    try {
      return e.pk.clone();
    } finally {
      e.destroy();
    }
  }

  public static byte[] publicKeyFromSecretKey(byte[] sk) {
    return publicKeyFromSecretKey(new SecretKey(sk));
  }

  private static void checkPublicKey(byte[] pk) {
    if (pk == null || pk.length != PUBLIC_KEY_LENGTH) {
      throw new MpqcException("invalid_key", "public key must be 1216 bytes");
    }
  }

  /** 32-byte fingerprint: SHA-256("mithril-pqc/v1/fingerprint" || pk). */
  public static byte[] fingerprint(byte[] publicKey) {
    checkPublicKey(publicKey);
    SHA256Digest d = new SHA256Digest();
    d.update(FP_LABEL, 0, FP_LABEL.length);
    d.update(publicKey, 0, publicKey.length);
    byte[] out = new byte[32];
    d.doFinal(out, 0);
    return out;
  }

  public static String fingerprintHex(byte[] publicKey) {
    return toHex(fingerprint(publicKey));
  }

  // ------------------------------------------------------------------ X-Wing KEM

  private static byte[] combiner(byte[] ssM, byte[] ssX, byte[] ctX, byte[] pkX) {
    SHA3Digest d = new SHA3Digest(256);
    for (byte[] p : new byte[][] {ssM, ssX, ctX, pkX, XWING_LABEL}) d.update(p, 0, p.length);
    byte[] out = new byte[32];
    d.doFinal(out, 0);
    return out;
  }

  private static MLKEMPublicKeyParameters mlkemPublicKey(byte[] pk) {
    byte[] ek = Arrays.copyOfRange(pk, 0, MLKEM_EK);
    try {
      return new MLKEMPublicKeyParameters(MLKEMParameters.ml_kem_768, ek);
    } catch (RuntimeException ex) {
      throw new MpqcException("invalid_key", "ML-KEM encapsulation key check failed");
    }
  }

  /** X-Wing EncapsulateDerand. FOR TEST VECTORS ONLY: {@code eseed} must never repeat. */
  public static KemResult kemEncapsulateDeterministic(byte[] publicKey, byte[] eseed) {
    checkPublicKey(publicKey);
    if (eseed == null || eseed.length != 64) throw new IllegalArgumentException("eseed must be 64 bytes");
    MLKEMPublicKeyParameters ek = mlkemPublicKey(publicKey);
    byte[] m = Arrays.copyOfRange(eseed, 0, 32);
    SecretWithEncapsulation swe;
    try {
      swe = MLKEMGenerator.internalGenerateEncapsulated(ek, m);
    } catch (RuntimeException ex) {
      throw new MpqcException("invalid_key", "ML-KEM encapsulation key check failed");
    } finally {
      zeroize(m);
    }
    byte[] ctM = swe.getEncapsulation();
    byte[] ssM = swe.getSecret();
    byte[] pkX = Arrays.copyOfRange(publicKey, MLKEM_EK, PUBLIC_KEY_LENGTH);
    byte[] ekX = Arrays.copyOfRange(eseed, 32, 64);
    byte[] ctX = new byte[32];
    X25519.scalarMultBase(ekX, 0, ctX, 0);
    byte[] ssX = new byte[32];
    boolean ok = X25519.calculateAgreement(ekX, 0, pkX, 0, ssX, 0);
    zeroize(ekX);
    if (!ok || isAllZero(ssX)) {
      zeroize(ssM);
      throw new MpqcException("invalid_key", "X25519 public key is low order");
    }
    byte[] ss = combiner(ssM, ssX, ctX, pkX);
    zeroize(ssM);
    zeroize(ssX);
    return new KemResult(concat(ctM, ctX), ss);
  }

  /** X-Wing Encapsulate with fresh randomness. Most callers want {@link #seal}. */
  public static KemResult kemEncapsulate(byte[] publicKey) {
    byte[] eseed = new byte[64];
    RANDOM.nextBytes(eseed);
    try {
      return kemEncapsulateDeterministic(publicKey, eseed);
    } finally {
      zeroize(eseed);
    }
  }

  private static byte[] decapsulateExpanded(byte[] kemCt, Expanded e) {
    byte[] ctM = Arrays.copyOfRange(kemCt, 0, MLKEM_CT);
    byte[] ctX = Arrays.copyOfRange(kemCt, MLKEM_CT, KEM_CIPHERTEXT_LENGTH);
    byte[] ssM = new MLKEMExtractor(e.dkM).extractSecret(ctM);
    byte[] ssX = new byte[32];
    boolean ok = X25519.calculateAgreement(e.skX, 0, ctX, 0, ssX, 0);
    if (!ok || isAllZero(ssX)) {
      zeroize(ssM);
      throw new MpqcException("decrypt", "decryption failed");
    }
    byte[] ss = combiner(ssM, ssX, ctX, e.pkX);
    zeroize(ssM);
    zeroize(ssX);
    return ss;
  }

  /** X-Wing Decapsulate. Returns the 32-byte shared secret. */
  public static byte[] kemDecapsulate(byte[] kemCiphertext, SecretKey sk) {
    if (kemCiphertext == null || kemCiphertext.length != KEM_CIPHERTEXT_LENGTH) {
      throw new MpqcException("format", "KEM ciphertext must be 1120 bytes");
    }
    Expanded e = new Expanded(sk);
    try {
      return decapsulateExpanded(kemCiphertext, e);
    } finally {
      e.destroy();
    }
  }

  // ------------------------------------------------------------------ envelope

  private static byte[] header(byte[] kid) {
    byte[] h = new byte[HEADER_LENGTH];
    h[0] = (byte) VERSION;
    h[1] = (byte) ALG_ID;
    System.arraycopy(kid, 0, h, 2, KID_LENGTH);
    return h;
  }

  private static byte[] okm(byte[] ss, byte[] header) {
    HKDFBytesGenerator g = new HKDFBytesGenerator(new SHA256Digest());
    g.init(new HKDFParameters(ss, HKDF_SALT, concat(HKDF_INFO, header)));
    byte[] okm = new byte[44];
    g.generateBytes(okm, 0, 44);
    return okm;
  }

  private static Cipher gcm(int mode, byte[] okm) throws GeneralSecurityException {
    Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
    SecretKeySpec key = new SecretKeySpec(okm, 0, 32, "AES");
    c.init(mode, key, new GCMParameterSpec(128, okm, 32, 12));
    return c;
  }

  /** Seal with caller-supplied encapsulation randomness. FOR TEST VECTORS ONLY. */
  public static byte[] sealDeterministic(byte[] plaintext, byte[] aad, byte[] publicKey, byte[] eseed) {
    if (plaintext.length > MAX_PLAINTEXT_LENGTH || aad.length > MAX_AAD_LENGTH) {
      throw new MpqcException("limit", "input too long");
    }
    try (KemResult kem = kemEncapsulateDeterministic(publicKey, eseed)) {
      byte[] h = header(Arrays.copyOf(fingerprint(publicKey), KID_LENGTH));
      byte[] kemCt = kem.kemCiphertext();
      byte[] ss = kem.sharedSecret();
      byte[] okm = okm(ss, h);
      zeroize(ss);
      try {
        Cipher c = gcm(Cipher.ENCRYPT_MODE, okm);
        c.updateAAD(concat(h, kemCt, aad));
        return concat(h, kemCt, c.doFinal(plaintext));
      } catch (GeneralSecurityException ex) {
        throw new IllegalStateException("AES-GCM unavailable", ex);
      } finally {
        zeroize(okm);
      }
    }
  }

  /** Encrypt {@code plaintext} to {@code recipientPublicKey}, binding {@code aad} (not stored). */
  public static byte[] seal(byte[] plaintext, byte[] aad, byte[] recipientPublicKey) {
    byte[] eseed = new byte[64];
    RANDOM.nextBytes(eseed);
    try {
      return sealDeterministic(plaintext, aad, recipientPublicKey, eseed);
    } finally {
      zeroize(eseed);
    }
  }

  /** Alias of {@link #seal}. */
  public static byte[] encapsulate(byte[] plaintext, byte[] aad, byte[] recipientPublicKey) {
    return seal(plaintext, aad, recipientPublicKey);
  }

  /** Decrypt an envelope produced by any mithril-pqc implementation. */
  public static byte[] open(byte[] envelope, byte[] aad, SecretKey sk) {
    if (envelope.length < 2) throw new MpqcException("format", "envelope too short");
    if (envelope[0] != VERSION || envelope[1] != ALG_ID) {
      throw new MpqcException("unsupported", "unsupported version or algorithm");
    }
    if (envelope.length < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH) {
      throw new MpqcException("format", "envelope too short");
    }
    if ((long) envelope.length > (long) HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + MAX_PLAINTEXT_LENGTH + TAG_LENGTH
        || aad.length > MAX_AAD_LENGTH) {
      throw new MpqcException("limit", "input too long");
    }
    Expanded e = new Expanded(sk);
    try {
      byte[] h = Arrays.copyOfRange(envelope, 0, HEADER_LENGTH);
      byte[] kid = Arrays.copyOf(fingerprint(e.pk), KID_LENGTH);
      if (!MessageDigest.isEqual(kid, Arrays.copyOfRange(h, 2, HEADER_LENGTH))) {
        throw new MpqcException("key_mismatch", "envelope is addressed to a different key");
      }
      byte[] kemCt = Arrays.copyOfRange(envelope, HEADER_LENGTH, HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH);
      byte[] ss = decapsulateExpanded(kemCt, e);
      byte[] okm = okm(ss, h);
      zeroize(ss);
      try {
        Cipher c = gcm(Cipher.DECRYPT_MODE, okm);
        c.updateAAD(concat(h, kemCt, aad));
        return c.doFinal(envelope, HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH,
            envelope.length - HEADER_LENGTH - KEM_CIPHERTEXT_LENGTH);
      } catch (AEADBadTagException ex) {
        throw new MpqcException("decrypt", "decryption failed");
      } catch (GeneralSecurityException ex) {
        throw new MpqcException("decrypt", "decryption failed");
      } finally {
        zeroize(okm);
      }
    } finally {
      e.destroy();
    }
  }

  public static byte[] open(byte[] envelope, byte[] aad, byte[] secretKey) {
    try (SecretKey sk = new SecretKey(secretKey)) {
      return open(envelope, aad, sk);
    }
  }

  /** Alias of {@link #open(byte[], byte[], SecretKey)}. */
  public static byte[] decapsulate(byte[] envelope, byte[] aad, SecretKey sk) {
    return open(envelope, aad, sk);
  }

  // ------------------------------------------------------------------ encodings and JSON form

  private static final char[] HEX = "0123456789abcdef".toCharArray();
  private static final String B64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

  public static String toHex(byte[] b) {
    char[] c = new char[b.length * 2];
    for (int i = 0; i < b.length; i++) {
      c[2 * i] = HEX[(b[i] >> 4) & 15];
      c[2 * i + 1] = HEX[b[i] & 15];
    }
    return new String(c);
  }

  /** Strict lower-case hex. */
  public static byte[] fromHex(String s) {
    if (s.length() % 2 != 0) throw new MpqcException("format", "invalid hex");
    byte[] out = new byte[s.length() / 2];
    for (int i = 0; i < out.length; i++) {
      int hi = "0123456789abcdef".indexOf(s.charAt(2 * i));
      int lo = "0123456789abcdef".indexOf(s.charAt(2 * i + 1));
      if (hi < 0 || lo < 0) throw new MpqcException("format", "invalid hex");
      out[i] = (byte) ((hi << 4) | lo);
    }
    return out;
  }

  public static String base64urlEncode(byte[] b) {
    StringBuilder s = new StringBuilder((b.length + 2) / 3 * 4);
    for (int i = 0; i < b.length; i += 3) {
      int len = Math.min(3, b.length - i);
      int n = (b[i] & 255) << 16;
      if (len > 1) n |= (b[i + 1] & 255) << 8;
      if (len > 2) n |= b[i + 2] & 255;
      for (int j = 0; j <= len; j++) s.append(B64.charAt((n >> (18 - 6 * j)) & 63));
    }
    return s.toString();
  }

  /** Strict, canonical base64url without padding. */
  public static byte[] base64urlDecode(String s) {
    if (s.length() % 4 == 1) throw new MpqcException("format", "invalid base64url");
    byte[] out = new byte[s.length() * 3 / 4];
    int o = 0;
    for (int i = 0; i < s.length(); i += 4) {
      int len = Math.min(4, s.length() - i);
      int n = 0;
      for (int j = 0; j < 4; j++) {
        int v = 0;
        if (j < len) {
          v = B64.indexOf(s.charAt(i + j));
          if (v < 0) throw new MpqcException("format", "invalid base64url");
        }
        n = (n << 6) | v;
      }
      out[o++] = (byte) (n >> 16);
      if (len > 2) out[o++] = (byte) (n >> 8);
      if (len > 3) out[o++] = (byte) n;
    }
    byte[] res = Arrays.copyOf(out, o);
    if (!base64urlEncode(res).equals(s)) throw new MpqcException("format", "non-canonical base64url");
    return res;
  }

  /** JSON form of an envelope (SPEC.md §5.2), compact. */
  public static String envelopeToJson(byte[] envelope) {
    if (envelope.length < HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH + TAG_LENGTH) {
      throw new MpqcException("format", "envelope too short");
    }
    if (envelope[0] != VERSION || envelope[1] != ALG_ID) throw new MpqcException("unsupported", "unsupported envelope");
    return "{\"v\":1,\"alg\":\"" + ALG_NAME + "\",\"kid\":\""
        + toHex(Arrays.copyOfRange(envelope, 2, HEADER_LENGTH)) + "\",\"enc\":\""
        + base64urlEncode(Arrays.copyOfRange(envelope, HEADER_LENGTH, HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH))
        + "\",\"ct\":\""
        + base64urlEncode(Arrays.copyOfRange(envelope, HEADER_LENGTH + KEM_CIPHERTEXT_LENGTH, envelope.length))
        + "\"}";
  }

  /** Parse the JSON form. Strict: exactly v, alg, kid, enc, ct. */
  public static byte[] envelopeFromJson(String json) {
    List<Json.Member> members = Json.parseFlatObject(json);
    if (members == null) throw new MpqcException("format", "invalid JSON envelope");
    List<String> names = new ArrayList<>();
    for (Json.Member m : members) names.add(m.name);
    names.sort(null);
    if (!names.equals(List.of("alg", "ct", "enc", "kid", "v"))) {
      throw new MpqcException("format", "JSON envelope must have exactly v, alg, kid, enc, ct");
    }
    Json.Member v = Json.get(members, "v");
    if (v.kind != Json.Kind.NUMBER || !v.text.equals("1")) throw new MpqcException("unsupported", "unsupported version");
    Json.Member alg = Json.get(members, "alg");
    if (alg.kind != Json.Kind.STRING || !alg.text.equals(ALG_NAME)) {
      throw new MpqcException("unsupported", "unsupported algorithm");
    }
    String kid = Json.string(members, "kid");
    if (kid.length() != 2 * KID_LENGTH) throw new MpqcException("format", "invalid kid");
    byte[] kidBytes = fromHex(kid);
    byte[] enc = base64urlDecode(Json.string(members, "enc"));
    if (enc.length != KEM_CIPHERTEXT_LENGTH) throw new MpqcException("format", "invalid enc length");
    byte[] ct = base64urlDecode(Json.string(members, "ct"));
    if (ct.length < TAG_LENGTH) throw new MpqcException("format", "ct too short");
    return concat(header(kidBytes), enc, ct);
  }

  public static String sealJson(byte[] plaintext, byte[] aad, byte[] recipientPublicKey) {
    return envelopeToJson(seal(plaintext, aad, recipientPublicKey));
  }

  public static byte[] openJson(String json, byte[] aad, SecretKey sk) {
    return open(envelopeFromJson(json), aad, sk);
  }

  public static byte[] openJson(String json, byte[] aad, byte[] secretKey) {
    try (SecretKey sk = new SecretKey(secretKey)) {
      return openJson(json, aad, sk);
    }
  }
}
