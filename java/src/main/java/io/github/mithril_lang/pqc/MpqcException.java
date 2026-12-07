package io.github.mithril_lang.pqc;

/** Every failure raised by mithril-pqc. {@link #code()} is stable across languages (SPEC.md §9). */
public final class MpqcException extends RuntimeException {
  private static final long serialVersionUID = 1L;
  private final String code;

  public MpqcException(String code, String message) {
    super(message);
    this.code = code;
  }

  /** One of: format, unsupported, key_mismatch, decrypt, invalid_key, limit. */
  public String code() {
    return code;
  }
}
