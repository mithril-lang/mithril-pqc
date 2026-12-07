"""Cross-language interop driver (see interop/README.md).  python tests/interop.py seal|open <dir>"""
import json
import pathlib
import sys

import mithril_pqc as m

V = json.loads((pathlib.Path(__file__).resolve().parents[2] / "vectors" / "v1.json").read_text())
KEY = V["vectors"][1]
pk, sk = bytes.fromhex(KEY["public_key"]), bytes.fromhex(KEY["secret_key"])


def main(cmd: str, d: pathlib.Path) -> int:
    if cmd == "seal":
        msgs = ["", "a", "interop from python", "x" * 1000, "鍵 🔑"]
        out = []
        for i, s in enumerate(msgs):
            pt, aad = s.encode(), (f"aad-{i}" if i % 2 else "").encode()
            out.append({"plaintext": pt.hex(), "aad": aad.hex(), "envelope": m.seal(pt, aad, pk).hex(),
                        "envelope_json": m.seal_json(pt, aad, pk)})
        doc = {"lang": "python", "public_key_fingerprint": m.fingerprint_hex(pk), "messages": out}
        (d / "python.json").write_text(json.dumps(doc, indent=1))
        print(f"python: sealed {len(out)} messages")
        return 0
    if cmd == "open":
        fail = 0
        for f in sorted(d.glob("*.json")):
            doc = json.loads(f.read_text())
            ok = 0
            for msg in doc["messages"]:
                try:
                    a = m.open(bytes.fromhex(msg["envelope"]), bytes.fromhex(msg["aad"]), sk)
                    b = m.open_json(msg["envelope_json"], bytes.fromhex(msg["aad"]), sk)
                    if a.hex() == msg["plaintext"] == b.hex():
                        ok += 1
                    else:
                        fail += 1
                except m.MpqcError as e:
                    fail += 1
                    print(f"python: {f.name}: {e.code} {e}", file=sys.stderr)
            print(f"python opened {doc['lang']}: {ok}/{len(doc['messages'])}")
        return 1 if fail else 0
    print("usage: interop.py seal|open <dir>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1], pathlib.Path(sys.argv[2])) if len(sys.argv) == 3 else 2)
