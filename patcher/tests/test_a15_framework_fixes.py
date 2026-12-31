#!/usr/bin/env python3
"""Positive and negative PC-only tests for the A15 framework guard fixes."""
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "patcher"))
sys.path.insert(0, str(ROOT / "patcher" / "guards"))

import build_overlays  # noqa: E402
import guard_verifier  # noqa: E402
import guest_a15_host_safety as safety  # noqa: E402

INITAPPS_HEADER = (
    ".method {mod} static resolveApexToScanPartition("
    "Lcom/android/server/pm/ApexManager$ActiveApexInfo;)"
    "Lcom/android/server/pm/ScanPartition;\n"
    "    .locals 6\n"
    "    return-void\n"
    ".end method\n"
)

KEYSTORE_ORIG = textwrap.dedent("""\
    .class public Landroid/security/KeyStoreAuthorization;
    .super Ljava/lang/Object;
    .source "KeyStoreAuthorization.java"

    .method public blacklist onDeviceLocked(I[JZ)I
        .locals 1

        invoke-direct {p0}, Landroid/security/KeyStoreAuthorization;->getService()Landroid/security/authorization/IKeystoreAuthorization;
        move-result-object v0
        invoke-interface {v0, p1, p2, p3}, Landroid/security/authorization/IKeystoreAuthorization;->onDeviceLocked(I[JZ)V
        const/4 p1, 0x0
        return p1
    .end method
""")

SSM_ORIG = textwrap.dedent("""\
    .class Landroid/app/SystemServiceRegistry$38;
    .super Landroid/app/SystemServiceRegistry$CachedServiceFetcher;
    .source "SystemServiceRegistry.java"

    .method public blacklist createService(Landroid/app/ContextImpl;)Landroid/os/RecoverySystem;
        .locals 1

        const-string/jumbo p1, "recovery"
        invoke-static {p1}, Landroid/os/ServiceManager;->getServiceOrThrow(Ljava/lang/String;)Landroid/os/IBinder;
        move-result-object p1
        invoke-static {p1}, Landroid/os/IRecoverySystem$Stub;->asInterface(Landroid/os/IBinder;)Landroid/os/IRecoverySystem;
        move-result-object p1
        new-instance v0, Landroid/os/RecoverySystem;
        invoke-direct {v0, p1}, Landroid/os/RecoverySystem;-><init>(Landroid/os/IRecoverySystem;)V
        return-object v0
    .end method
""")

RECOVERY_STUB = textwrap.dedent("""\
    .class public final Landroid/os/RecoverySystem;
    .super Ljava/lang/Object;
    .source "RecoverySystem.java"

    .method public constructor <init>()V
        .locals 0
        invoke-direct {p0}, Ljava/lang/Object;-><init>()V
        return-void
    .end method
""")

UPDATE_STUB = textwrap.dedent("""\
    .class public Landroid/os/UpdateEngine;
    .super Ljava/lang/Object;
    .source "UpdateEngine.java"

    .method public noop()V
        .locals 0
        return-void
    .end method
""")

update_stable_stub = UPDATE_STUB.replace("UpdateEngine", "UpdateEngineStable")


def write_smali(root: Path, rel: str, content: str) -> Path:
    path = root / "smali_classes3" / rel
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(content)
    return path


def make_framework_tree(root: Path, keystore=KEYSTORE_ORIG, ssm=SSM_ORIG):
    write_smali(root, "android/os/RecoverySystem.smali", RECOVERY_STUB)
    write_smali(root, "android/os/UpdateEngine.smali", UPDATE_STUB)
    write_smali(root, "android/os/UpdateEngineStable.smali", update_stable_stub)
    if keystore is not None:
        write_smali(root, "android/security/KeyStoreAuthorization.smali", keystore)
    if ssm is not None:
        write_smali(root, "android/app/SystemServiceRegistry$38.smali", ssm)


class InitAppsHelperFixTest(unittest.TestCase):
    def make_tree(self, modifier="private"):
        tmp = tempfile.TemporaryDirectory(dir="/tmp/opencode")
        root = Path(tmp.name)
        d = root / "smali_classes2" / "com/android/server/pm"
        d.mkdir(parents=True)
        (d / "InitAppsHelper.smali").write_text(INITAPPS_HEADER.format(mod=modifier))
        return tmp, root, d / "InitAppsHelper.smali"

    def test_positive_preserves_private_and_is_idempotent(self):
        tmp, root, path = self.make_tree("private")
        with tmp:
            build_overlays.patch_honor_apex_partition_paths(root)
            txt = path.read_text()
            self.assertIn(".method private static resolveApexToScanPartition(", txt)
            self.assertNotIn(".method public static resolveApexToScanPartition(", txt)
            self.assertIn("hl_norm_sys", txt)
            build_overlays.patch_honor_apex_partition_paths(root)

    def test_positive_preserves_public(self):
        tmp, root, path = self.make_tree("public")
        with tmp:
            build_overlays.patch_honor_apex_partition_paths(root)
            self.assertIn(".method public static resolveApexToScanPartition(", path.read_text())

    def test_negative_zero_matches_fails_closed(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            with self.assertRaisesRegex(RuntimeError, "found 0"):
                build_overlays.patch_honor_apex_partition_paths(Path(td))

    def test_negative_multiple_matches_fails_closed(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            for name in ("a", "b"):
                d = root / name / "smali_classes2" / "com/android/server/pm"
                d.mkdir(parents=True)
                (d / "InitAppsHelper.smali").write_text(INITAPPS_HEADER.format(mod="private"))
            with self.assertRaisesRegex(RuntimeError, "found 2"):
                build_overlays.patch_honor_apex_partition_paths(root)


class FrameworkGuardTest(unittest.TestCase):
    def test_positive_helpers_insert_entry_guards(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root)
            files = safety.smali_files(root)
            safety.guard_framework_keystore_lock(files)
            safety.guard_framework_recovery_lookup(files)
            ks = (root / "smali_classes3/android/security/KeyStoreAuthorization.smali").read_text()
            ssm = (root / "smali_classes3/android/app/SystemServiceRegistry$38.smali").read_text()
            self.assertIn(safety.MARK, ks)
            self.assertIn("return v0", ks)
            self.assertLess(ks.index(safety.MARK), ks.index("IKeystoreAuthorization;->onDeviceLocked("))
            self.assertIn(safety.MARK, ssm)
            self.assertIn("return-object v0", ssm)
            self.assertLess(ssm.index(safety.MARK), ssm.index("getServiceOrThrow"))

    def test_negative_missing_or_mismatched_files_fail_closed(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root, keystore=None)
            with self.assertRaisesRegex(RuntimeError, "missing android/security/KeyStoreAuthorization"):
                safety.guard_framework_keystore_lock(safety.smali_files(root))
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root, ssm=None)
            with self.assertRaisesRegex(RuntimeError, "missing android/app/SystemServiceRegistry\\$38"):
                safety.guard_framework_recovery_lookup(safety.smali_files(root))
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root, keystore=KEYSTORE_ORIG.replace("IKeystoreAuthorization;->onDeviceLocked", "IKeystoreAuthorization;->unrelated"))
            with self.assertRaisesRegex(RuntimeError, "missing expected host onDeviceLocked call"):
                safety.guard_framework_keystore_lock(safety.smali_files(root))
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root, ssm=SSM_ORIG.replace('"recovery"', '"not_recovery"'))
            with self.assertRaisesRegex(RuntimeError, "missing expected recovery service lookup"):
                safety.guard_framework_recovery_lookup(safety.smali_files(root))

    def test_positive_verifier_passes_guarded_tree(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root)
            files = safety.smali_files(root)
            safety.guard_framework_keystore_lock(files)
            safety.guard_framework_recovery_lookup(files)
            self.assertEqual(guard_verifier.verify_framework_tree(root), [])

    def test_negative_verifier_rejects_unguarded_tree(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root)
            violations = guard_verifier.verify_framework_tree(root)
            self.assertTrue(any("UNGUARDED KeyStoreAuthorization.onDeviceLocked" in v for v in violations))
            self.assertTrue(any('UNGUARDED ServiceManager lookup for "recovery"' in v for v in violations))


class AnnotationScanTest(unittest.TestCase):
    ANNOT = textwrap.dedent("""\
        .class Landroid/os/RecoverySystem$2;
        .super Ljava/lang/Object;
        .source "RecoverySystem.java"

        .annotation system Ldalvik/annotation/EnclosingMethod;
            value = Landroid/os/RecoverySystem;->processPackage(Landroid/content/Context;Ljava/io/File;)V
        .end annotation

        .annotation system Ldalvik/annotation/EnclosingMethod;
            value = Landroid/os/UpdateEngine;->bind(Landroid/os/UpdateEngineCallback;Landroid/os/Handler;)Z
        .end annotation
    """)

    def test_positive_annotations_are_not_executable_violations(self):
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root, keystore=None, ssm=None)
            write_smali(root, "android/os/RecoverySystem$2.smali", self.ANNOT)
            self.assertEqual(guard_verifier.verify_framework_tree(root), [])

    def test_negative_executable_call_after_annotation_is_still_flagged(self):
        content = self.ANNOT + textwrap.dedent("""
            .method public run()V
                .locals 0
                .annotation system Ldalvik/annotation/Throws;
                    value = {
                        Ljava/lang/Exception;
                    }
                .end annotation
                invoke-static {p0}, Landroid/os/RecoverySystem;->processPackage(Landroid/content/Context;Ljava/io/File;)V
                return-void
            .end method
        """)
        with tempfile.TemporaryDirectory(dir="/tmp/opencode") as td:
            root = Path(td)
            make_framework_tree(root, keystore=None, ssm=None)
            write_smali(root, "android/os/RecoverySystem$2.smali", content)
            violations = guard_verifier.verify_framework_tree(root)
            self.assertTrue(any("UNGUARDED RecoverySystem call" in v for v in violations))


if __name__ == "__main__":
    unittest.main(verbosity=2)
