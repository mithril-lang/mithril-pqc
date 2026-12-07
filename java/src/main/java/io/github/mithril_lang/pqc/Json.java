package io.github.mithril_lang.pqc;

import java.util.ArrayList;
import java.util.List;

/** Minimal reader for the flat JSON envelope object, so the library has no JSON dependency. */
final class Json {
  enum Kind { STRING, NUMBER, OTHER }

  static final class Member {
    final String name;
    final Kind kind;
    final String text;

    Member(String name, Kind kind, String text) {
      this.name = name;
      this.kind = kind;
      this.text = text;
    }
  }

  private final String s;
  private int i;

  private Json(String s) {
    this.s = s;
  }

  static Member get(List<Member> ms, String name) {
    for (Member m : ms) if (m.name.equals(name)) return m;
    throw new MpqcException("format", "missing " + name);
  }

  static String string(List<Member> ms, String name) {
    Member m = get(ms, name);
    if (m.kind != Kind.STRING) throw new MpqcException("format", name + " must be a string");
    return m.text;
  }

  /** Returns null on any syntax error or duplicate member. */
  static List<Member> parseFlatObject(String s) {
    if (s == null) return null;
    Json p = new Json(s);
    try {
      List<Member> out = new ArrayList<>();
      if (!p.eat('{')) return null;
      p.ws();
      if (!p.eat('}')) {
        while (true) {
          p.ws();
          String k = p.string();
          if (k == null || !p.eat(':')) return null;
          Member m = p.value(k);
          if (m == null) return null;
          for (Member e : out) if (e.name.equals(k)) return null;
          out.add(m);
          if (p.eat(',')) continue;
          if (!p.eat('}')) return null;
          break;
        }
      }
      p.ws();
      return p.i == s.length() ? out : null;
    } catch (IndexOutOfBoundsException | NumberFormatException ex) {
      return null;
    }
  }

  private void ws() {
    while (i < s.length() && " \t\n\r".indexOf(s.charAt(i)) >= 0) i++;
  }

  private boolean eat(char c) {
    ws();
    if (i < s.length() && s.charAt(i) == c) {
      i++;
      return true;
    }
    return false;
  }

  private String string() {
    if (!eat('"')) return null;
    StringBuilder b = new StringBuilder();
    while (true) {
      char c = s.charAt(i++);
      if (c == '"') return b.toString();
      if (c < 0x20) return null;
      if (c != '\\') {
        b.append(c);
        continue;
      }
      char e = s.charAt(i++);
      switch (e) {
        case '"': case '\\': case '/': b.append(e); break;
        case 'b': b.append('\b'); break;
        case 'f': b.append('\f'); break;
        case 'n': b.append('\n'); break;
        case 'r': b.append('\r'); break;
        case 't': b.append('\t'); break;
        case 'u': b.append((char) Integer.parseInt(s.substring(i, i + 4), 16)); i += 4; break;
        default: return null;
      }
    }
  }

  private Member value(String name) {
    ws();
    char c = s.charAt(i);
    if (c == '"') {
      String v = string();
      return v == null ? null : new Member(name, Kind.STRING, v);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
      int st = i;
      while (i < s.length() && "-+.eE0123456789".indexOf(s.charAt(i)) >= 0) i++;
      return new Member(name, Kind.NUMBER, s.substring(st, i));
    }
    for (String lit : new String[] {"true", "false", "null"}) {
      if (s.startsWith(lit, i)) {
        i += lit.length();
        return new Member(name, Kind.OTHER, lit);
      }
    }
    if (c == '{' || c == '[') {
      int depth = 0;
      while (true) {
        char d = s.charAt(i);
        if (d == '"') {
          if (string() == null) return null;
          continue;
        }
        if (d == '{' || d == '[') depth++;
        if (d == '}' || d == ']') {
          depth--;
          if (depth == 0) {
            i++;
            return new Member(name, Kind.OTHER, "");
          }
        }
        i++;
      }
    }
    return null;
  }
}
