"""离线回归。python.exe -I -B -X utf8 tests/full/update-patch.py
可附加 --verify 旧.apk 新.apk 增量.gz [--manifest stable.json] 做本地逐字节核验。
仅在虚构 ZIP 用例中替换外部签名工具的元数据，不安装 APK，也不读取签名材料。
"""
import argparse
import contextlib
import filecmp
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import random
import struct
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[2]
TOOLS = Path(os.environ.get("YQ_TOOLS", r"E:\YQAndroidTools"))
JARS = TOOLS / "downloads"
SPEC = importlib.util.spec_from_file_location("make_update", ROOT / "scripts/make-update.py")
maker = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(maker)
APP = "app.yinqi.android.full"
BLOCK = 128 * 1024
COPY = struct.pack(">ii", 0, 1)
HEADER = struct.pack(">4si", b"YQQ1", 1)
ONE = HEADER + COPY


def digest(path):
    with path.open("rb") as src:
        return hashlib.file_digest(src, "sha256").hexdigest()


def compile_runner(work):
    java = [str(TOOLS / "jdk/bin/java.exe"), "-Dfile.encoding=UTF-8", "-XX:-UsePerfData",
            "-Djava.io.tmpdir=" + str(work), "-Xmx768m"]
    runner = work / "runner.jar"
    stdlib = str(JARS / "kotlin-stdlib.jar")
    compiler = os.pathsep.join(str(JARS / (name + ".jar")) for name in (
        "annotations", "coroutines", "kotlin-compiler-embeddable", "kotlin-daemon-embeddable",
        "kotlin-reflect", "kotlin-script-runtime", "kotlin-stdlib", "trove4j"))
    subprocess.run([*java, "-cp", compiler, "org.jetbrains.kotlin.cli.jvm.K2JVMCompiler",
                    "-no-reflect", "-no-stdlib", "-jvm-target", "17", "-classpath", stdlib,
                    "-d", runner, ROOT / "android/full/src/UpdatePatch.kt",
                    ROOT / "tests/full/UpdatePatchRunner.kt"], check=True, cwd=work, timeout=120)
    return [*java, "-cp", str(runner) + os.pathsep + stdlib, "app.yinqi.android.UpdatePatchRunnerKt"]


class UpdateTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(dir=WORK)
        self.addCleanup(temp.cleanup)
        self.dir = Path(temp.name)
        self.base = self.dir / "旧.apk"
        self.target = self.dir / "新.apk"
        self.diff = self.dir / "增量.gz"
        self.out = self.dir / "重建.apk"
        self.base.write_bytes(b"abcdefgh")

    def apply_patch(self, size, budget=-1, reject=None):
        run = subprocess.run([*RUNNER, self.base.resolve(), self.diff.resolve(), self.out.resolve(), str(size), str(budget)],
                             cwd=self.dir, capture_output=True, encoding="utf-8", timeout=180)
        self.assertEqual(run.returncode, 3 if reject else 0, run.stdout + run.stderr)
        status, value, polls = run.stdout.strip().split()
        self.assertEqual(status, "REJECTED" if reject else "OK")
        if reject:
            self.assertIn(value, reject)
        else:
            self.assertEqual(value, digest(self.out))
            self.assertEqual(self.out.stat().st_size, size)
        return int(polls)

    def verify_files(self, base, target, diff, manifest=None):
        self.base, self.diff = base, diff
        before = digest(base), digest(diff)
        size = target.stat().st_size
        if manifest:
            channel = json.loads(manifest.read_text("utf-8"))
            self.assertEqual(channel["format"], 1)
            steps = [step for step in channel["steps"] if step["patch"] == before[1]]
            self.assertEqual(len(steps), 1)
            step = steps[0]
            self.assertEqual((step["base"], step["sha256"]), (before[0], digest(target)))
            self.assertEqual((step["bytes"], step["length"]), (size, diff.stat().st_size))
            self.assertTrue(step["from"] < step["code"] <= channel["latest"])
        self.apply_patch(size)
        self.assertTrue(filecmp.cmp(self.out, target, shallow=False))
        self.assertEqual(before, (digest(base), digest(diff)))

    def test_copy_literal_seek_and_truncate_existing_output(self):
        self.diff.write_bytes(gzip.compress(struct.pack(">4si", b"YQQ1", 4)
                                           + struct.pack(">iiii", 5, 3, -1, 3) + b"!\0?"
                                           + struct.pack(">iiii", 2, 4, 2, 4)))
        self.out.write_bytes(b"old data" * 100)
        self.assertEqual(self.apply_patch(14), 4)
        self.assertEqual(self.out.read_bytes(), b"fgh!\0?cdefcdef")

    def test_instruction_count_limit_inclusive(self):
        self.diff.write_bytes(gzip.compress(struct.pack(">4si", b"YQQ1", 75000) + COPY * 75000))
        self.assertEqual(self.apply_patch(75000), 75000)
        self.assertEqual(self.out.read_bytes(), b"a" * 75000)

    def test_header_and_range_errors(self):
        cases = {
            "bad magic": (b"XXXX" + ONE[4:], 1),
            "empty list": (b"YQQ1" + struct.pack(">i", 0), 1),
            "too many": (b"YQQ1" + struct.pack(">i", 75001), 1),
            "invalid offset": (HEADER + struct.pack(">ii", -2, 1), 1),
            "copy past end": (HEADER + struct.pack(">ii", 7, 2), 2),
            "offset addition overflows int": (HEADER + struct.pack(">ii", 2147483647, 2), 2),
            "empty instruction": (HEADER + struct.pack(">ii", 0, 0), 1),
            "negative length": (HEADER + struct.pack(">ii", 0, -1), 1),
            "output overrun": (HEADER + struct.pack(">ii", 0, 2), 1),
            "output short": (ONE, 2),
            "zero output": (ONE, 0),
            "oversize output": (ONE, 1073741825),
            "unused data": (ONE + b"garbage", 1),
        }
        for reason, (payload, size) in cases.items():
            with self.subTest(reason):
                self.diff.write_bytes(gzip.compress(payload))
                self.apply_patch(size, reject=("IllegalArgumentException",))

    def test_second_gzip_member_contains_unused_data(self):
        self.diff.write_bytes(gzip.compress(ONE) + gzip.compress(b"unused"))
        self.apply_patch(1, reject=("IllegalArgumentException",))

    def test_physical_patch_size_limits(self):
        for size in (0, 90000001):
            with self.subTest(size=size):
                with self.diff.open("wb") as stream:
                    stream.truncate(size)
                self.apply_patch(1, reject=("IllegalArgumentException",))
                self.assertFalse(self.out.exists())

    def test_truncated_or_corrupt_input(self):
        valid = gzip.compress(ONE)
        corrupt = bytearray(valid)
        corrupt[-8] ^= 1
        cases = {
            "not gzip": b"invalid",
            "missing gzip trailer": valid[:-3],
            "gzip checksum": corrupt,
            "missing header": gzip.compress(ONE[:6]),
            "missing copy length": gzip.compress(ONE[:-1]),
            "short literal": gzip.compress(HEADER + struct.pack(">ii", -1, 3) + b"12"),
        }
        for reason, compressed in cases.items():
            with self.subTest(reason):
                self.diff.write_bytes(compressed)
                self.apply_patch(3 if reason == "short literal" else 1,
                                 reject=("EOFException", "ZipException"))

    def test_cancel_before_start_and_mid_copy_or_literal_then_retry(self):
        data = random.Random(37).randbytes(2 * BLOCK + 1)
        self.base.write_bytes(data)
        for pos in (0, -1):
            data_op = HEADER + struct.pack(">ii", pos, len(data))
            self.diff.write_bytes(gzip.compress(data_op + (data if pos == -1 else b"")))
            for budget in (0, 1):
                with self.subTest(pos=pos, budget=budget):
                    polls = self.apply_patch(len(data), budget, ("IllegalStateException",))
                    self.assertEqual(polls, budget + 1)
                    # apply 失败可以留下半成品，AppUpdates 的 finally 才负责清理。
                    self.assertLessEqual(self.out.stat().st_size, budget * BLOCK)
                    self.assertEqual(self.apply_patch(len(data)), 3)
                    self.assertTrue(filecmp.cmp(self.out, self.base, shallow=False))

    def archive(self, path, version, custom=b"fixed"):
        with zipfile.ZipFile(path, "w") as z:
            z.writestr("assets/private/中文.bin", custom)
            z.writestr("classes.dex", b"code" + bytes([version]), compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("res/raw/large.bin", random.Random(71).randbytes(BLOCK * 2))
            z.writestr("res/raw/empty", b"")
            z.writestr("assets/game/index.html", str(version))
            z.comment = b"mock-apk-" + bytes([version])

    def generate(self, old=1, code=2, app=APP, pin="fake", extra=()):
        out = self.dir / f"update-{code}"
        args = ["make-update.py", str(self.base), str(self.target), str(out), "--notes", "虚构更新", *extra]
        metadata = [(APP, old, str(old), "fake"), (app, code, str(code), pin)]
        with patch.object(sys, "argv", args), patch.object(maker, "signed_info", side_effect=metadata), \
                contextlib.redirect_stdout(io.StringIO()):
            maker.main()
        return out / "stable.json"

    def test_python_generation_to_jvm_and_previous_chain(self):
        self.archive(self.base, 1)
        self.archive(self.target, 2)
        first = self.generate()
        step = json.loads(first.read_text("utf-8"))["steps"][0]
        self.assertEqual(step["notes"], "虚构更新")
        self.assertLess(step["length"], BLOCK)
        name = step["patch"] + ".gz"
        self.verify_files(self.base, self.target, first.parent / name, first)
        self.base, self.target = self.target, self.dir / "新版.apk"
        self.archive(self.target, 3)
        second = self.generate(2, 3, extra=("--previous", str(first)))
        steps = json.loads(second.read_text("utf-8"))["steps"]
        self.assertEqual(steps[:-1], [step])
        self.assertEqual(digest(second.parent / name), step["patch"])
        self.verify_files(self.base, self.target, second.parent / (steps[-1]["patch"] + ".gz"), second)

    def test_reuse_compressed_script_and_reject_unknown_source(self):
        coded = random.Random(81).randbytes(BLOCK) + b"fixture-local-content" * 2200
        updated = b"intro" + coded[:30000] + b"small-change" + coded[30000:]
        with zipfile.ZipFile(self.base,"w") as z:
            z.writestr("assets/game/assets/main-abcdefgh.js",coded,compress_type=zipfile.ZIP_DEFLATED)
        with zipfile.ZipFile(self.target,"w") as z:
            z.writestr("assets/game/assets/main-ijklmnop.js",updated)
        options = ("--reuse-web","--reviewed-web-sha256",hashlib.sha256(updated).hexdigest())
        with self.assertRaisesRegex(ValueError,"installed updater"):
            self.generate(old=20200,code=20300,extra=options)
        manifest=self.generate(old=20201,code=20300,extra=options)
        diff=next(manifest.parent.glob("*.gz"))
        raw=gzip.decompress(diff.read_bytes())
        self.assertEqual(raw[:4],b"YQQ2")
        self.assertLess(len(raw),2048)
        self.assertNotIn(b"fixture-local-content"*3,raw)
        self.verify_files(self.base,self.target,diff,manifest)
        for start in (maker.WEB_START+len(coded)-1,2147483647):
            diff.write_bytes(gzip.compress(struct.pack(">4siii",b"YQQ2",1,start,2)))
            self.apply_patch(2,reject=("IllegalArgumentException",))

    def test_generator_rejects_unrelated_builds_and_private_changes(self):
        self.archive(self.base, 1)
        self.archive(self.target, 2, custom=b"changed")
        for options, message in ((dict(app=APP+"lab"), "wrong package"), (dict(code=1), "incompatible APK"),
                                 (dict(pin="other"), "incompatible APK"), ({}, "Review private changes")):
            with self.subTest(options=options), self.assertRaisesRegex(ValueError, message):
                self.generate(**options)

    def test_generator_same_name_and_size_single_byte_change(self):
        # 短于文件名的改动仍须从数据段计算摘要。特意保留固定长度及 ZIP 扩展字段。
        for path, value in ((self.base, b"1"), (self.target, b"2")):
            with zipfile.ZipFile(path, "w") as z:
                item = zipfile.ZipInfo("assets/game/index.html")
                item.extra = struct.pack("<HH2s", 0x9999, 2, b"AA")
                z.writestr(item, value)
        manifest = self.generate()
        self.verify_files(self.base, self.target, next(manifest.parent.glob("*.gz")), manifest)

    def test_generator_shifted_directory_and_reviewed_web_content(self):
        self.archive(self.base, 1)
        web = b"console.log('fixture');"
        with zipfile.ZipFile(self.target, "w") as z:
            z.writestr("assets/game/assets/main.js", web, compress_type=zipfile.ZIP_DEFLATED)
            z.writestr("res/raw/large.bin", random.Random(71).randbytes(2 * BLOCK))
            z.writestr("assets/private/中文.bin", b"fixed")
        with self.assertRaisesRegex(ValueError, "Review private changes"):
            self.generate(extra=("--reviewed-web-sha256", "0" * 64))
        manifest = self.generate(extra=("--reviewed-web-sha256", hashlib.sha256(web).hexdigest()))
        self.verify_files(self.base, self.target, next(manifest.parent.glob("*.gz")), manifest)

    def test_generator_rejects_corrupt_previous_patch(self):
        self.archive(self.base, 1)
        self.archive(self.target, 2)
        first = self.generate()
        old_patch = next(first.parent.glob("*.gz"))
        old_patch.write_bytes(b"x" * old_patch.stat().st_size)
        self.base, self.target = self.target, self.dir / "新版.apk"
        self.archive(self.target, 3)
        with self.assertRaisesRegex(ValueError, "missing earlier patch"):
            self.generate(2, 3, extra=("--previous", str(first)))

    def verify_local(self):
        self.verify_files(*args.verify, args.manifest)
        print(f"APK byte match: {self.out.stat().st_size} bytes, SHA-256 {digest(self.out)}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--verify", nargs=3, type=Path, metavar=("BASE", "TARGET", "PATCH"))
    parser.add_argument("--manifest", type=Path)
    args = parser.parse_args()
    if args.manifest and not args.verify:
        parser.error("--manifest requires --verify")
    (ROOT / ".work").mkdir(exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="patch-test-", dir=ROOT / ".work") as folder:
        WORK = Path(folder)
        RUNNER = compile_runner(WORK)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(UpdateTests)
        if args.verify:
            suite.addTest(UpdateTests("verify_local"))
        result = unittest.TextTestRunner(stream=sys.stdout, verbosity=2).run(suite)
        sys.exit(0 if result.wasSuccessful() else 1)
