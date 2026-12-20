# Builds a clean, Chrome Web Store-ready zip with strictly POSIX "/" entry paths
# Output: dist/phishiphy-cws-v<version>.zip (excludes node_modules, tests, scripts, dev files, FP32 model)

import json
import os
import zipfile

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
EXT_DIR = os.path.abspath(os.path.join(SCRIPT_DIR, ".."))
ROOT_DIR = os.path.abspath(os.path.join(EXT_DIR, ".."))

ALLOWED_LIB_FILES = {
    "transformers.min.js",
    "ort-wasm-simd-threaded.asyncify.mjs",
    "ort-wasm-simd-threaded.asyncify.wasm",
}
ALLOWED_DATA_FILES = {
    "rules.json",
    "calibration.json",
    "threat-bloom.json",
}
FORBIDDEN_FRAGMENTS = ("node_modules/", "tests/", "scripts/", "package.json", "package-lock.json", "README.md", "model.onnx")


def collectRuntimeFiles():
    files = []

    def add(relPath):
        fullPath = os.path.join(EXT_DIR, relPath.replace("/", os.sep))
        if not os.path.isfile(fullPath):
            raise FileNotFoundError(f"Missing required runtime file: {relPath}")
        files.append((fullPath, relPath))

    # 1. manifest.json
    add("manifest.json")

    # 2. Brand icons & wordmarks (phishiphy-*.png / phishiphy-*.svg only)
    iconsDir = os.path.join(EXT_DIR, "icons")
    for name in sorted(os.listdir(iconsDir)):
        if name.startswith("phishiphy-") and name.endswith((".png", ".svg")):
            add(f"icons/{name}")

    # 3. Runtime JSON configs & compiled Threat Bloom filter
    for name in sorted(ALLOWED_DATA_FILES):
        add(f"data/{name}")

    # 4. Quantized ONNX model & tokenizer assets (skip any intermediate FP32 model.onnx)
    modelDir = os.path.join(EXT_DIR, "model-chrome")
    for curRoot, _, filenames in os.walk(modelDir):
        for fn in sorted(filenames):
            if fn == "model.onnx":
                continue
            full = os.path.join(curRoot, fn)
            rel = os.path.relpath(full, EXT_DIR).replace(os.sep, "/")
            files.append((full, rel))

    # 5. Extension source & slim WASM runtime
    srcDir = os.path.join(EXT_DIR, "src")
    for curRoot, _, filenames in os.walk(srcDir):
        relDir = os.path.relpath(curRoot, EXT_DIR).replace(os.sep, "/")
        for fn in sorted(filenames):
            rel = f"{relDir}/{fn}"
            if relDir == "src/lib" and fn not in ALLOWED_LIB_FILES:
                continue
            files.append((os.path.join(curRoot, fn), rel))

    return files


def verifyArchive(zipPath):
    with zipfile.ZipFile(zipPath, "r") as zf:
        names = zf.namelist()
        assert "manifest.json" in names, "manifest.json missing at archive root"
        assert all("\\" not in name for name in names), "Archive contains Windows backslash paths"
        for bad in FORBIDDEN_FRAGMENTS:
            offenders = [name for name in names if bad in name]
            assert not offenders, f"Forbidden entries in CWS package ({bad}): {offenders}"
        libEntries = sorted(name.split("/")[-1] for name in names if name.startswith("src/lib/"))
        assert libEntries == sorted(ALLOWED_LIB_FILES), f"Unexpected src/lib entries: {libEntries}"
        uncompressedBytes = sum(info.file_size for info in zf.infolist())
    zippedBytes = os.path.getsize(zipPath)
    return len(names), uncompressedBytes, zippedBytes


def main():
    with open(os.path.join(EXT_DIR, "manifest.json"), "r", encoding="utf-8") as f:
        manifest = json.load(f)
    version = manifest["version"]

    distDir = os.path.join(ROOT_DIR, "dist")
    os.makedirs(distDir, exist_ok=True)
    outPath = os.path.join(distDir, f"phishiphy-cws-v{version}.zip")

    entries = collectRuntimeFiles()
    with zipfile.ZipFile(outPath, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
        for fullPath, arcName in entries:
            zf.write(fullPath, arcname=arcName)

    count, rawBytes, zipBytes = verifyArchive(outPath)
    print(
        f"CWS package created: {outPath}\n"
        f"  files={count} | uncompressed={rawBytes/1024/1024:.2f} MB | zipped={zipBytes/1024/1024:.2f} MB"
    )


if __name__ == "__main__":
    main()
