package io.github.mithril_lang.pqc;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class MithrilPqcTest {
  static final ObjectMapper M = new ObjectMapper();
  static final JsonNode V;

  static {
    try {
      V = M.readTree(Files.readString(Path.of("..", "vectors", "v1.json")));
    } catch (Exception e) {
      throw new ExceptionInInitializerError(e);
    }
  }

  static byte[] h(JsonNode n) {
    return MithrilPqc.fromHex(n.asText());
  }

  static String code(Runnable r) {
    try {
      r.run();
    } catch (MpqcException e) {
      return e.code();
    }
    return "accepted";
  }

  static byte[] utf8(String s) {
    return s.getBytes(StandardCharsets.UTF_8);
  }

  @Test
  void positiveVectorsAreByteExact() throws Exception {
    assertEquals(MithrilPqc.SPEC_VERSION, V.get("spec_version").asText());
    for (JsonNode v : V.get("vectors")) {
      String name = v.get("name").asText();
      KeyPair kp = MithrilPqc.generateKeyPair(h(v.get("secret_key")));
      assertEquals(v.get("public_key").asText(), MithrilPqc.toHex(kp.publicKey()), name);
      assertEquals(v.get("fingerprint").asText(), MithrilPqc.fingerprintHex(kp.publicKey()), name);
      try (KemResult kem = MithrilPqc.kemEncapsulateDeterministic(kp.publicKey(), h(v.get("eseed")))) {
        assertEquals(v.get("kem_ciphertext").asText(), MithrilPqc.toHex(kem.kemCiphertext()), name);
        assertEquals(v.get("kem_shared_secret").asText(), MithrilPqc.toHex(kem.sharedSecret()), name);
      }
      assertEquals(v.get("kem_shared_secret").asText(),
          MithrilPqc.toHex(MithrilPqc.kemDecapsulate(h(v.get("kem_ciphertext")), kp.secretKey())));
      byte[] env = MithrilPqc.sealDeterministic(h(v.get("plaintext")), h(v.get("aad")), kp.publicKey(), h(v.get("eseed")));
      assertEquals(v.get("envelope").asText(), MithrilPqc.toHex(env), name);
      assertArrayEquals(h(v.get("plaintext")), MithrilPqc.open(h(v.get("envelope")), h(v.get("aad")), kp.secretKey()));
      String json = M.writeValueAsString(v.get("envelope_json"));
      assertArrayEquals(h(v.get("plaintext")), MithrilPqc.openJson(json, h(v.get("aad")), kp.secretKey()));
      assertEquals(v.get("envelope_json"), M.readTree(MithrilPqc.envelopeToJson(env)));
    }
  }

  @Test
  void negativeOpen() {
    for (JsonNode n : V.get("negative_open")) {
      assertEquals(n.get("error").asText(),
          code(() -> MithrilPqc.open(h(n.get("envelope")), h(n.get("aad")), h(n.get("secret_key")))),
          n.get("name").asText());
    }
  }

  @Test
  void negativeOpenJson() {
    for (JsonNode n : V.get("negative_open_json")) {
      assertEquals(n.get("error").asText(),
          code(() -> MithrilPqc.openJson(n.get("json").asText(), h(n.get("aad")), h(n.get("secret_key")))),
          n.get("name").asText());
    }
  }

  @Test
  void negativeSeal() {
    for (JsonNode n : V.get("negative_seal")) {
      assertEquals(n.get("error").asText(),
          code(() -> MithrilPqc.seal(utf8("x"), new byte[0], h(n.get("public_key")))), n.get("name").asText());
    }
  }

  @Test
  void randomRoundTrip() {
    KeyPair kp = MithrilPqc.generateKeyPair();
    byte[] a = MithrilPqc.seal(utf8("secret"), utf8("ctx"), kp.publicKey());
    byte[] b = MithrilPqc.encapsulate(utf8("secret"), utf8("ctx"), kp.publicKey());
    assertFalse(Arrays.equals(a, b));
    assertEquals(MithrilPqc.HEADER_LENGTH + MithrilPqc.KEM_CIPHERTEXT_LENGTH + 6 + MithrilPqc.TAG_LENGTH, a.length);
    assertArrayEquals(utf8("secret"), MithrilPqc.open(a, utf8("ctx"), kp.secretKey()));
    assertArrayEquals(utf8("secret"), MithrilPqc.decapsulate(b, utf8("ctx"), kp.secretKey()));
    String j = MithrilPqc.sealJson(utf8("secret"), utf8("ctx"), kp.publicKey());
    assertArrayEquals(utf8("secret"), MithrilPqc.openJson(j, utf8("ctx"), kp.secretKey()));
    assertArrayEquals(kp.publicKey(), kp.secretKey().publicKey());
  }

  @Test
  void bitFlipsRejected() {
    KeyPair kp = MithrilPqc.generateKeyPair();
    byte[] env = MithrilPqc.seal(utf8("bitflip"), utf8("a"), kp.publicKey());
    for (int i = 0; i < env.length; i += 7) {
      byte[] e = env.clone();
      e[i] ^= (byte) (1 << (i % 8));
      assertNotEquals("accepted", code(() -> MithrilPqc.open(e, utf8("a"), kp.secretKey())), "byte " + i);
    }
  }

  @Test
  void secretKeyDestroy() {
    KeyPair kp = MithrilPqc.generateKeyPair();
    SecretKey sk = kp.secretKey();
    assertEquals("SecretKey(..)", sk.toString());
    sk.close();
    assertTrue(sk.isDestroyed());
    assertThrows(IllegalStateException.class, sk::toBytes);
    assertEquals("invalid_key", code(() -> new SecretKey(new byte[31])));
  }

  @Test
  void duplicateJsonMemberRejected() throws Exception {
    String j = M.writeValueAsString(V.get("vectors").get(1).get("envelope_json"));
    assertEquals("format", code(() -> MithrilPqc.envelopeFromJson(j.substring(0, j.length() - 1) + ",\"v\":1}")));
  }

  @Test
  void base64urlStrict() {
    assertEquals("Zm9vYg", MithrilPqc.base64urlEncode(utf8("foob")));
    assertArrayEquals(utf8("foob"), MithrilPqc.base64urlDecode("Zm9vYg"));
    assertEquals("format", code(() -> MithrilPqc.base64urlDecode("Zm9vYh")));
    assertEquals("format", code(() -> MithrilPqc.base64urlDecode("Zm9vYg==")));
  }

  @Test
  void xwingDraft11Vectors() throws Exception {
    JsonNode x = M.readTree(Files.readString(Path.of("..", "vectors", "xwing-draft-11.json")));
    assertEquals(3, x.get("vectors").size());
    for (JsonNode v : x.get("vectors")) {
      SecretKey sk = new SecretKey(h(v.get("sk")));
      assertEquals(v.get("pk").asText(), MithrilPqc.toHex(sk.publicKey()));
      try (KemResult r = MithrilPqc.kemEncapsulateDeterministic(h(v.get("pk")), h(v.get("eseed")))) {
        assertEquals(v.get("ct").asText(), MithrilPqc.toHex(r.kemCiphertext()));
        assertEquals(v.get("ss").asText(), MithrilPqc.toHex(r.sharedSecret()));
      }
      assertEquals(v.get("ss").asText(), MithrilPqc.toHex(MithrilPqc.kemDecapsulate(h(v.get("ct")), sk)));
    }
  }
}
