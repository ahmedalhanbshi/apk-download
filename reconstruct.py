from pathlib import Path
import hashlib, json, sys, re

base_path, staging, output_path = map(Path, sys.argv[1:])
base = base_path.read_bytes()
manifest = json.loads((staging / "manifest.json").read_text(encoding="utf-8"))
sha = lambda b: hashlib.sha256(b).hexdigest()
assert len(base) == manifest["baseSize"] == 73879732
assert sha(base) == manifest["baseSha256"] == "ae202259e5bf17c96874b99387a287475ff98ca3e97dfd3df256052d6bf496b5"
assert manifest["size"] == 73289908
assert manifest["sha256"] == "39b25f81b09902c6bd47004f6de40d62c5e5ecaf31cbc2ed77afad82dfab4b3e"
parts = manifest["parts"]
assert len(parts) == 70
out = bytearray()
for part_index, part in enumerate(parts):
    count = part["size"]
    assert type(count) is int and 0 < count <= 1048576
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
