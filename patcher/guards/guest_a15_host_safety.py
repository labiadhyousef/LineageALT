#!/usr/bin/env python3
"""Fail-closed Android 15 guards for recovery and host update entry points.

This is deliberately shape checked: every required method must be present and
is replaced at entry with a safe failure before it can touch shared services.
Run once for the services.jar and framework.jar smali trees.
"""
import os
import re
import sys
from pathlib import Path

MARK = "# OneOS: blocked by guest_a15_host_safety.py"
METHOD = re.compile(r"^\.method ([^\n]+)$")
LOCALS = re.compile(r"^(\s*)\.locals (\d+)$")


def smali_files(root):
    out = {}
    for d, _, files in os.walk(root):
        for name in files:
            if name.endswith(".smali"):
                p = Path(d) / name
                rel = str(p.relative_to(root)).split("/", 1)[-1][:-6]
                out[rel] = p
    return out


def method_blocks(text):
    lines = text.splitlines()
    blocks = []
    i = 0
    while i < len(lines):
        m = METHOD.match(lines[i])
        if not m:
            i += 1
            continue
        j = i + 1
        while j < len(lines) and lines[j] != ".end method":
            j += 1
        if j == len(lines):
            raise RuntimeError(f"unterminated method: {lines[i]}")
        blocks.append((i, j, m.group(1)))
        i = j + 1
    return lines, blocks


def return_kind(signature):
    desc = signature.rsplit(")", 1)[-1]
    if desc == "V":
        return "void"
    if desc in ("Z", "B", "S", "C", "I", "J", "F", "D"):
        return "scalar"
    if desc.startswith(("L", "[")):
        return "object"
    raise RuntimeError(f"unsupported return descriptor in {signature}")


def guard_method(lines, start, end, signature, label):
    block = lines[start:end + 1]
    if MARK in "\n".join(block):
        raise RuntimeError(f"already guarded: {signature}")
    local_i = next((i for i in range(start + 1, end) if LOCALS.match(lines[i])), None)
    if local_i is None:
        raise RuntimeError(f"no .locals directive: {signature}")
    m = LOCALS.match(lines[local_i])
    lines[local_i] = f"{m.group(1)}.locals {max(2, int(m.group(2)))}"
    i = local_i + 1
    while i < end and (not lines[i].strip() or lines[i].lstrip().startswith((".param", ".end param", ".annotation"))):
        if lines[i].lstrip().startswith(".annotation"):
            i += 1
            while i < end and lines[i].strip() != ".end annotation":
                i += 1
        i += 1
    method_name = signature.split("(", 1)[0]
    if method_name == "<init>":
        if signature != "<init>()V":
            raise RuntimeError(f"unsupported constructor signature for entry guard: {signature}")
        super_call = "invoke-direct {p0}, Ljava/lang/Object;-><init>()V"
        if super_call not in "\n".join(block):
            raise RuntimeError(f"constructor {signature} does not invoke {super_call}")
        lines[i:i] = [
            f"    {MARK}",
            f"    {super_call}",
            '    const-string v0, "OneOS"',
            f'    const-string v1, "guest blocked {label}"',
            "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
            "    move-result v0",
            "    new-instance v0, Ljava/lang/IllegalStateException;",
            f'    const-string v1, "guest blocked {label}"',
            "    invoke-direct {v0, v1}, Ljava/lang/IllegalStateException;-><init>(Ljava/lang/String;)V",
            "    throw v0",
        ]
        return
    lines[i:i] = [
        f"    {MARK}",
        '    const-string v0, "OneOS"',
        f'    const-string v1, "guest blocked {label}"',
        "    invoke-static {v0, v1}, Landroid/util/Slog;->w(Ljava/lang/String;Ljava/lang/String;)I",
        "    move-result v0",
    ]
    kind = return_kind(signature)
    if kind == "void":
        lines[i + 5:i + 5] = ["    return-void"]
    elif kind == "object":
        lines[i + 5:i + 5] = ["    const/4 v0, 0x0", "    return-object v0"]
    elif signature.endswith(")Z"):
        lines[i + 5:i + 5] = ["    const/4 v0, 0x0", "    return v0"]
    else:
        lines[i + 5:i + 5] = ["    const/4 v0, -0x1", "    return v0"]


def guard_exact(path, required, label_prefix):
    text = path.read_text(errors="replace")
    lines, blocks = method_blocks(text)
    by_sig = {}
    for start, end, head in blocks:
        sig = head.split()[-1]
        by_sig.setdefault(sig, []).append((start, end, head))
    for sig in required:
        matches = by_sig.get(sig, [])
        if len(matches) != 1:
            raise RuntimeError(f"{path}: required method {sig} found {len(matches)} times")
        start, end, _ = matches[0]
        guard_method(lines, start, end, sig, f"{label_prefix}.{sig.split('(')[0]}")
        # Reparse after insertion so later method offsets stay accurate.
        lines, blocks = method_blocks("\n".join(lines))
        by_sig = {}
        for s, e, h in blocks:
            by_sig.setdefault(h.split()[-1], []).append((s, e, h))
    path.write_text("\n".join(lines) + "\n")


def guard_methods_matching(path, predicate, label_prefix):
    text = path.read_text(errors="replace")
    lines, blocks = method_blocks(text)
    selected = [(h.split()[-1], "\n".join(lines[s:e + 1]))
                for s, e, h in blocks if predicate(h, "\n".join(lines[s:e + 1]))]
    if not selected:
        raise RuntimeError(f"{path}: no methods matched required guard selector")
    for sig, _ in selected:
        lines, blocks = method_blocks("\n".join(lines))
        matches = [(s, e) for s, e, h in blocks if h.split()[-1] == sig]
        if len(matches) != 1:
            raise RuntimeError(f"{path}: {sig} found {len(matches)} times")
        guard_method(lines, *matches[0], sig, f"{label_prefix}.{sig.split('(')[0]}")
    path.write_text("\n".join(lines) + "\n")
    return len(selected)


def guard_boot_receiver_aftermath(path):
    text = path.read_text(errors="replace")
    pat = re.compile(
        r"([ \t]*)invoke-static \{p1\}, Landroid/os/RecoverySystem;->handleAftermath\(Landroid/content/Context;\)Ljava/lang/String;\s*\n\s*move-result-object p1",
    )
    matches = list(pat.finditer(text))
    if len(matches) != 1:
        raise RuntimeError(f"{path}: expected 1 BootReceiver handleAftermath call, found {len(matches)}")
    ind = matches[0].group(1)
    repl = (
        f"{ind}# OneOS: call-site blocked by guest_a15_host_safety.py\n"
        f"{ind}# Never read/delete recovery or uncrypt files from guest BootReceiver.\n"
        f"{ind}const/4 p1, 0x0"
    )
    text = text[:matches[0].start()] + repl + text[matches[0].end():]
    path.write_text(text)


UPDATE_ENGINE_REF_RE = re.compile(
    r"Landroid/os/(?:I?UpdateEngine(?:Stable)?);->|"
    r"new-instance\s+[vp]\d+,\s+Landroid/os/UpdateEngine(?:Stable)?;"
)


def services(root):
    files = smali_files(root)
    required = {
        "com/android/server/MasterClearReceiver$1": ["run()V"],
        "com/android/server/devicepolicy/FactoryResetter": ["factoryResetInternalUnchecked()V"],
        "com/android/server/devicepolicy/NonAbUpdateInstaller": ["installUpdateInThread()V"],
        "com/android/server/power/ShutdownThread$7": ["run()V"],
        "com/android/server/devicepolicy/AbUpdateInstaller": ["installUpdateInThread()V"],
        "com/android/server/profcollect/ProfcollectForwardingService": ["registerOTAObserver()V"],
        "com/android/server/recoverysystem/RecoverySystemService": [
            "armRebootEscrow(Ljava/lang/String;Z)Lcom/android/server/recoverysystem/RecoverySystemService$RebootPreparationError;",
            "rebootWithLskfImpl(Ljava/lang/String;Ljava/lang/String;Z)I",
            "allocateSpaceForUpdate(Ljava/lang/String;)Z",
            "checkAndWaitForUncryptService()Z",
            "clearBcb()Z",
            "clearLskf(Ljava/lang/String;)Z",
            "isLskfCaptured(Ljava/lang/String;)Z",
            "onPreparedForReboot(Z)V",
            "onShellCommand(Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;Ljava/io/FileDescriptor;[Ljava/lang/String;Landroid/os/ShellCallback;Landroid/os/ResultReceiver;)V",
            "onSystemServicesReady()V",
            "rebootRecoveryWithCommand(Ljava/lang/String;)V",
            "rebootWithLskf(Ljava/lang/String;Ljava/lang/String;Z)I",
            "rebootWithLskfAssumeSlotSwitch(Ljava/lang/String;Ljava/lang/String;)I",
            "requestLskf(Ljava/lang/String;Landroid/content/IntentSender;)Z",
            "setupBcb(Ljava/lang/String;)Z",
            "verifySlotForNextBoot(Z)Z",
        ],
        "com/android/server/recoverysystem/RecoverySystemService$Injector": [
            "connectService()Lcom/android/server/recoverysystem/RecoverySystemService$UncryptSocket;",
            "getBootControl()Landroid/hardware/boot/IBootControl;",
            "getUncryptPackageFileWriter()Ljava/io/FileWriter;",
            "uncryptPackageFileDelete()Z",
        ],
        "com/android/server/recoverysystem/RecoverySystemService$UncryptSocket": [
            "connectService()Z",
            "sendCommand(Ljava/lang/String;)V",
        ],
        "com/android/server/recoverysystem/hal/BootControlHIDL": [
            "getService()Lcom/android/server/recoverysystem/hal/BootControlHIDL;",
            "isServicePresent()Z",
            "isV1_2ServicePresent()Z",
            "markBootSuccessful()V",
            "setActiveBootSlot(I)V",
            "setSlotAsUnbootable(I)V",
            "setSnapshotMergeStatus(I)V",
        ],
        "com/android/server/locksettings/RebootEscrowManager": [
            "armRebootEscrowIfNeeded()I",
            "callToRebootEscrowIfNeeded(IB[B)V",
            "clearRebootEscrow()Z",
            "clearRebootEscrowIfNeeded()V",
            "getAndClearRebootEscrowKey(Ljavax/crypto/SecretKey;Landroid/os/Handler;)Lcom/android/server/locksettings/RebootEscrowKey;",
            "loadRebootEscrowDataIfAvailable(Landroid/os/Handler;)V",
            "prepareRebootEscrow()Z",
        ],
        "com/android/server/locksettings/RebootEscrowProviderHalImpl": [
            "clearRebootEscrowKey()V",
            "getAndClearRebootEscrowKey(Ljavax/crypto/SecretKey;)Lcom/android/server/locksettings/RebootEscrowKey;",
            "hasRebootEscrowSupport()Z",
            "storeRebootEscrowKey(Lcom/android/server/locksettings/RebootEscrowKey;Ljavax/crypto/SecretKey;)Z",
        ],
        "com/android/server/locksettings/RebootEscrowProviderHalImpl$Injector": [
            "getRebootEscrow()Landroid/hardware/rebootescrow/IRebootEscrow;",
        ],
    }
    changed = []
    for cls, sigs in required.items():
        if cls not in files:
            raise RuntimeError(f"services.jar missing required class {cls}")
        guard_exact(files[cls], sigs, cls.rsplit("/", 1)[-1])
        changed.append(cls)
    boot_receiver = files.get("com/android/server/BootReceiver")
    if boot_receiver is None:
        raise RuntimeError("services.jar missing required class com/android/server/BootReceiver")
    guard_boot_receiver_aftermath(boot_receiver)
    changed.append("com/android/server/BootReceiver")
    # Every service-side UpdateEngine / UpdateEngineStable reference must be
    # inert at method entry, including constructors and callbacks.
    for cls, path in files.items():
        if cls.startswith(("android/os/IUpdateEngine", "android/os/UpdateEngine")):
            continue
        text = path.read_text(errors="replace")
        lines, blocks = method_blocks(text)
        sigs = [h.split()[-1] for s, e, h in blocks
                if UPDATE_ENGINE_REF_RE.search("\n".join(lines[s:e + 1]))
                and MARK not in "\n".join(lines[s:e + 1])]
        if sigs:
            guard_methods_matching(path, lambda h, body, wanted=set(sigs): h.split()[-1] in wanted,
                                   path.stem)
    return changed


RECOVERY_DANGER_NAMES = {
    "allocateSpaceForUpdate", "bootCommand", "cancelScheduledUpdate",
    "clearBcb", "clearLskf", "clearPrepareForUnattendedUpdate",
    "handleAftermath", "installPackage", "isLskfCaptured",
    "isPreparedForUnattendedUpdate", "prepareForUnattendedUpdate",
    "processPackage", "rebootAndApply", "rebootPromptAndWipeUserData",
    "rebootRecoveryWithCommand", "rebootWipeAb", "rebootWipeCache",
    "rebootWipeUserData", "rebootWithLskf", "rebootWithLskfAssumeSlotSwitch",
    "recursiveDelete", "removeEuiccInvisibleSubs", "requestLskf",
    "scheduleUpdateOnBoot", "setupBcb", "uncrypt", "wipeEuiccData",
    "wipePartitionToExt4",
}


def guard_framework_keystore_lock(files):
    path = files.get("android/security/KeyStoreAuthorization")
    if path is None:
        raise RuntimeError("framework.jar missing android/security/KeyStoreAuthorization")
    text = path.read_text(errors="replace")
    if "Landroid/security/authorization/IKeystoreAuthorization;->onDeviceLocked(" not in text:
        raise RuntimeError("KeyStoreAuthorization missing expected host onDeviceLocked call")
    guard_exact(path, ["onDeviceLocked(I[JZ)I"], "KeyStoreAuthorization")


def guard_framework_recovery_lookup(files):
    path = files.get("android/app/SystemServiceRegistry$38")
    if path is None:
        raise RuntimeError("framework.jar missing android/app/SystemServiceRegistry$38")
    text = path.read_text(errors="replace")
    if (
        not re.search(r'const-string(?:/jumbo)?\s+[vp]\d+,\s+"recovery"', text)
        or "Landroid/os/ServiceManager;->getServiceOrThrow(" not in text
    ):
        raise RuntimeError("SystemServiceRegistry$38 missing expected recovery service lookup")
    guard_exact(
        path,
        ["createService(Landroid/app/ContextImpl;)Landroid/os/RecoverySystem;"],
        "SystemServiceRegistry$38",
    )


def framework(root):
    files = smali_files(root)
    recovery = files.get("android/os/RecoverySystem")
    update = files.get("android/os/UpdateEngine")
    update_stable = files.get("android/os/UpdateEngineStable")
    if recovery is None or update is None or update_stable is None:
        raise RuntimeError("framework.jar missing RecoverySystem, UpdateEngine, or UpdateEngineStable")
    guarded_recovery = guard_methods_matching(
        recovery,
        lambda h, body: (h.split()[-1].split("(", 1)[0] in RECOVERY_DANGER_NAMES)
        or "->bootCommand(" in body
        or "->rebootRecoveryWithCommand(" in body
        or "Landroid/os/IRecoverySystem;->" in body,
        "RecoverySystem",
    )
    recovery_text = recovery.read_text(errors="replace")
    recovery_methods = {h.split()[-1].split("(", 1)[0]
                        for _, _, h in method_blocks(recovery_text)[1]}
    for required_name in (
        "allocateSpaceForUpdate", "bootCommand", "cancelScheduledUpdate",
        "clearBcb", "clearLskf", "clearPrepareForUnattendedUpdate",
        "handleAftermath", "installPackage", "isLskfCaptured",
        "isPreparedForUnattendedUpdate", "prepareForUnattendedUpdate",
        "processPackage", "rebootAndApply", "rebootPromptAndWipeUserData",
        "rebootRecoveryWithCommand", "rebootWipeAb", "rebootWipeCache",
        "rebootWipeUserData", "rebootWithLskf", "rebootWithLskfAssumeSlotSwitch",
        "recursiveDelete", "removeEuiccInvisibleSubs", "requestLskf",
        "scheduleUpdateOnBoot", "setupBcb", "uncrypt", "wipeEuiccData",
        "wipePartitionToExt4",
    ):
        if required_name not in recovery_methods:
            raise RuntimeError(f"framework.jar RecoverySystem missing required A15 API {required_name}")
    if guarded_recovery < 28:
        raise RuntimeError(f"framework.jar RecoverySystem guarded only {guarded_recovery} methods")
    guarded_update = guard_methods_matching(
        update,
        lambda h, body: h.split()[-1] == "<init>()V"
        or h.split()[-1].startswith("bind(")
        or "Landroid/os/IUpdateEngine;->" in body,
        "UpdateEngine",
    )
    if guarded_update < 17:
        raise RuntimeError(f"framework.jar UpdateEngine guarded only {guarded_update} methods (expected >= 17)")
    guarded_update_stable = guard_methods_matching(
        update_stable,
        lambda h, body: h.split()[-1] == "<init>()V"
        or h.split()[-1].startswith("bind(")
        or "Landroid/os/IUpdateEngineStable;->" in body,
        "UpdateEngineStable",
    )
    if guarded_update_stable < 5:
        raise RuntimeError(f"framework.jar UpdateEngineStable guarded only {guarded_update_stable} methods (expected >= 5)")
    guard_framework_keystore_lock(files)
    guard_framework_recovery_lookup(files)
    return guarded_recovery, guarded_update, guarded_update_stable


def main():
    if len(sys.argv) != 3 or sys.argv[1] not in ("services", "framework"):
        raise SystemExit("usage: guest_a15_host_safety.py <services|framework> <smali-root>")
    root = Path(sys.argv[2])
    if not root.is_dir():
        raise SystemExit(f"not a smali directory: {root}")
    try:
        if sys.argv[1] == "services":
            print(f"guarded services classes: {', '.join(services(root))}")
        else:
            recovery_count, update_count, stable_count = framework(root)
            print(
                f"guarded RecoverySystem methods={recovery_count}, "
                f"UpdateEngine methods={update_count}, "
                f"UpdateEngineStable methods={stable_count}"
            )
    except RuntimeError as exc:
        raise SystemExit(f"FAIL CLOSED: {exc}")


if __name__ == "__main__":
    main()
