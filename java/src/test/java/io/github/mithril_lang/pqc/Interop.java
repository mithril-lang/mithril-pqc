package io.github.mithril_lang.pqc;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

/** Cross-language interop driver (see interop/README.md): Interop seal|open DIR. */
public final class Interop {
  public static void main(String[] args) throws Exception {
    ObjectMapper om = new ObjectMapper();
    JsonNode key = om.readTree(Files.readString(Path.of("..", "vectors", "v1.json"))).get("vectors").get(1);
    byte[] pk = MithrilPqc.fromHex(key.get("public_key").asText());
    byte[] sk = MithrilPqc.fromHex(key.get("secret_key").asText());
    if (args.length != 2) {
      System.err.println("usage: Interop seal|open DIR");
      System.exit(2);
    }
    Path dir = Path.of(args[1]);
    if (args[0].equals("seal")) {
      String[] msgs = {"", "a", "interop from java", "x".repeat(1000), "鍵 🔑"};
      ArrayNode out = om.createArrayNode();
      for (int i = 0; i < msgs.length; i++) {
        byte[] pt = msgs[i].getBytes(StandardCharsets.UTF_8);
        byte[] aad = (i % 2 == 1 ? "aad-" + i : "").getBytes(StandardCharsets.UTF_8);
        ObjectNode m = out.addObject();
        m.put("plaintext", MithrilPqc.toHex(pt));
        m.put("aad", MithrilPqc.toHex(aad));
        m.put("envelope", MithrilPqc.toHex(MithrilPqc.seal(pt, aad, pk)));
        m.put("envelope_json", MithrilPqc.sealJson(pt, aad, pk));
      }
      ObjectNode doc = om.createObjectNode();
      doc.put("lang", "java");
      doc.put("public_key_fingerprint", MithrilPqc.fingerprintHex(pk));
      doc.set("messages", out);
      Files.writeString(dir.resolve("java.json"), om.writerWithDefaultPrettyPrinter().writeValueAsString(doc));
      System.out.println("java: sealed " + msgs.length + " messages");
    } else if (args[0].equals("open")) {
      int fail = 0;
      List<Path> files;
      try (Stream<Path> s = Files.list(dir)) {
        files = s.filter(p -> p.toString().endsWith(".json")).sorted().toList();
      }
      for (Path f : files) {
        JsonNode doc = om.readTree(Files.readString(f));
        int ok = 0;
        for (JsonNode m : doc.get("messages")) {
          byte[] pt = MithrilPqc.fromHex(m.get("plaintext").asText());
          byte[] aad = MithrilPqc.fromHex(m.get("aad").asText());
          try {
            byte[] a = MithrilPqc.open(MithrilPqc.fromHex(m.get("envelope").asText()), aad, sk);
            byte[] b = MithrilPqc.openJson(m.get("envelope_json").asText(), aad, sk);
            if (Arrays.equals(a, pt) && Arrays.equals(b, pt)) ok++;
            else fail++;
          } catch (MpqcException e) {
            fail++;
            System.err.println("java: " + f + ": " + e.code());
          }
        }
        System.out.println("java opened " + doc.get("lang").asText() + ": " + ok + "/" + doc.get("messages").size());
      }
      System.exit(fail > 0 ? 1 : 0);
    } else {
      System.err.println("usage: Interop seal|open DIR");
      System.exit(2);
    }
  }
}
