from pathlib import Path
import hashlib, json, sys, re

base_path, staging, output_path = map(Path, sys.argv[1:])
base = base_path.read_bytes()
manifest = json.loads((staging / "manifest.json").read_text(encoding="utf-8"))
sha = lambda b: hashlib.sha256(b).hexdigest()
assert len(base) == manifest["baseSize"] == 73290616
assert sha(base) == manifest["baseSha256"] == "2fcf1d0bb0b43a134b61361936d7356e3d61cf04ba5e3b1539d7c403949ffe7c"
assert manifest["size"] == 73536676
assert manifest["sha256"] == "c6391b9f4011e0d3e39c5954229f5beba22c96c4e5ccc85c56942ca624566c9b"
parts = manifest["parts"]
assert len(parts) == 30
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
