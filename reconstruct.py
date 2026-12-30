from pathlib import Path
import hashlib, json, sys, re

base_path, staging, output_path = map(Path, sys.argv[1:])
base = base_path.read_bytes()
manifest = json.loads((staging / "manifest.json").read_text(encoding="utf-8"))
sha = lambda b: hashlib.sha256(b).hexdigest()
assert len(base) == manifest["baseSize"] == 73667744
assert sha(base) == manifest["baseSha256"] == "ed1028fc483987ad1e9814d01199fbd1c11b8aad0b25c052f2f6c071e8661c88"
assert manifest["size"] == 73667744
assert manifest["sha256"] == "3e5cf7c204f959fa8c33e8854363f4944dad3785ccb7143eca7d4dca74029f5a"
parts = manifest["parts"]
assert len(parts) == 27
out = bytearray()
for part_index, part in enumerate(parts):
    count = part["size"]
    assert type(count) is int and 0 < count <= 4194304
    assert len(out) + count <= manifest["size"]
    if "file" in part:
        assert set(part) == {"size", "sha256", "file"}
        expected = f"parts/{part_index:03d}.bin"
        assert part["file"] == expected
        chunk = (staging / expected).read_bytes()
    else:
        assert set(part) == {"size", "sha256", "oldOffset"}
        offset = part["oldOffset"]
        assert type(offset) is int and 0 <= offset <= len(base)-count
        chunk = base[offset:offset+count]
    assert len(chunk) == count and sha(chunk) == part["sha256"]
    out.extend(chunk)
assert len(out) == manifest["size"] and sha(out) == manifest["sha256"]
output_path.write_bytes(out)
print("Exact signed APK reconstructed", len(out), sha(out))
