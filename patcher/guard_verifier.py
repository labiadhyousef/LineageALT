#!/usr/bin/env python3
"""
honorlineage GuardVerifier — Independent fail-closed static smali auditor.

Scans an unpacked smali directory tree of services_patched.jar (default) or
framework_patched.jar (--framework) and FAILS (exit 1) if ANY forbidden
destructive host call, unguarded recovery/update/boot-control/reboot-escrow
path, unguarded keystore2 lock-state report, invalid constructor guard,
bypassable guard marker, orphaned HonorGuestFp helper, dangerous ServiceManager
lookup, reflective Gatekeeper/ServiceManager usage, or empty try/catch range
remains.
"""
import os
import re
import sys
from pathlib import Path

FORBIDDEN_VOLD = {
    "destroyUserStorage", "prepareUserStorage", "format", "partition",
    "forgetPartition", "moveStorage", "onUserRemoved", "abortChanges",
    "startCheckpoint", "shutdown", "sdlockErase",
    "createUserStorageKeys", "destroyUserStorageKeys",
    "setCeStorageProtection", "unlockCeStorage", "lockCeStorage",
}

FORBIDDEN_INSTALLD_ALWAYS = {
    "destroyUserData", "moveCompleteApp", "moveAppDataPath",
    "copyAppDataPath", "migrateAppData", "restoreAppDataSnapshot",
    "onPrivateVolumeRemoved", "reconcileSdkData",
}

FORBIDDEN_INSTALLD_PER_APP = {
    "destroyAppData", "clearAppData",
    "clearAppDataWithPreservedCacheEntries", "destroyAppDataSnapshot",
    "destroyCeSnapshotsNotSpecified", "destroyPccData", "rmPackageDir",
    "cleanupInvalidPackageDirs", "freeCache",
}

FORBIDDEN_KEYSTORE = {
    "clearNamespace", "onUserRemoved", "onUserLskfRemoved", "onUserAdded",
    "migrateKeyNamespace", "initUserSuperKeys", "deleteAllKeys",
}

FORBIDDEN_GATEKEEPER = {
    "enroll", "clearSecureUserId", "reportDeviceSetupComplete",
}

RECOVERY_DANGER_NAMES = (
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
)

HOST_GUARD_MARK = "# OneOS: blocked by guest_a15_host_safety.py"
FP_CLASS = "Lcom/android/server/locksettings/HonorGuestFp;"

RE_VOLD = re.compile(r"invoke-(?:interface|virtual)(?:/range)?\s+\{[^}]*\},\s+Landroid/os/IVold(?:\$Stub\$Proxy)?;->(\w+)\(")
RE_INSTALLD = re.compile(r"invoke-(?:interface|virtual)(?:/range)?\s+\{[^}]*\},\s+Landroid/os/IInstalld(?:\$Stub\$Proxy)?;->(\w+)\(")
RE_KEYSTORE = re.compile(r"invoke-static(?:/range)?\s+\{[^}]*\},\s+Landroid/security/AndroidKeyStoreMaintenance;->(\w+)\(")
RE_GK = re.compile(r"invoke-(?:interface|virtual)(?:/range)?\s+\{[^}]*\},\s+Landroid/service/gatekeeper/IGateKeeperService(?:\$Stub\$Proxy)?;->(\w+)\(")
RE_WIPE = re.compile(r"Landroid/os/RecoverySystem;->rebootPromptAndWipeUserData\(")
RE_COMMIT = re.compile(r"Landroid/os/storage/IStorageManager;->commitChanges\(\)V")
RE_POWERCTL = re.compile(r'const-string(?:/jumbo)?\s+[vp]\d+,\s+"sys\.powerctl"')
RE_INSTALLD_AS_IFACE = re.compile(r"Landroid/os/IInstalld\$Stub;->asInterface\(Landroid/os/IBinder;\)Landroid/os/IInstalld;")
RE_INSTALLD_STR = re.compile(r'const-string(?:/jumbo)?\s+[vp]\d+,\s+"installd"\s*$')
RE_HLINSTLD_STR = re.compile(r'const-string(?:/jumbo)?\s+[vp]\d+,\s+"hlinstld"\s*$')
RE_DANGEROUS_SVC_STR = re.compile(
    r'const-string(?:/jumbo)?\s+[vp]\d+,\s+"(vold|recovery|update_engine|'
    r'android\.os\.UpdateEngineService|android\.os\.UpdateEngineStableService|'
    r'android\.hardware\.rebootescrow\.IRebootEscrow/default)"\s*$'
)
RE_SVC_MGR = re.compile(
    r"Landroid/os/ServiceManager;->(?:getService|getServiceOrThrow|checkService|waitForService|waitForDeclaredService)\("
)
RE_SECRETKEEPER_DEL = re.compile(r"ISecretkeeper;->deleteAll\(")
RE_TRY_START = re.compile(r"^\s*:try_start_(\w+)\s*$")
RE_TRY_END = re.compile(r"^\s*:try_end_(\w+)\s*$")
RE_RECOVERY_DANGER = re.compile(
    r"Landroid/os/RecoverySystem;->(?:" + "|".join(RECOVERY_DANGER_NAMES) + r")\("
)
RE_UPDATE_ENGINE = re.compile(
    r"Landroid/os/(?:I?UpdateEngine(?:Stable)?);->|"
    r"new-instance\s+[vp]\d+,\s+Landroid/os/UpdateEngine(?:Stable)?;"
)
RE_BOOTCTL_CALL = re.compile(
    r"Lcom/android/server/recoverysystem/hal/BootControlHIDL;->|"
    r"Landroid/hardware/boot/(?:V1_[012]/)?IBootControl(?:\$Stub\$Proxy|\$Proxy)?;->"
)
RE_REBOOT_ESCROW_CALL = re.compile(
    r"Landroid/hardware/rebootescrow/IRebootEscrow(?:\$Stub\$Proxy)?;->"
)
RE_KS_AUTH_ONLOCKED = re.compile(
    r"Landroid/security/(?:KeyStoreAuthorization|authorization/IKeystoreAuthorization(?:\$Stub\$Proxy)?);->onDeviceLocked\("
)
RE_REFLECT_SVC = re.compile(r'"android\.os\.ServiceManager"')
RE_GK_SVC_STR = re.compile(r'"android\.service\.gatekeeper\.IGateKeeperService"')
ALLOWED_GK_SVC_CLASSES = {
    "com/android/server/locksettings/LockSettingsService.smali",
    "com/android/server/locksettings/BiometricDeferredQueue.smali",
}
RE_METHOD_BLOCK = re.compile(r"(?ms)^\.method ([^\n]+)\n(.*?)^\.end method")

# Exact method signatures that must be entry-guarded in services.jar.
REQUIRED_SERVICE_GUARDS = {
    "com/android/server/MasterClearReceiver$1.smali": ["run()V"],
    "com/android/server/devicepolicy/FactoryResetter.smali": ["factoryResetInternalUnchecked()V"],
    "com/android/server/devicepolicy/NonAbUpdateInstaller.smali": ["installUpdateInThread()V"],
    "com/android/server/power/ShutdownThread$7.smali": ["run()V"],
    "com/android/server/devicepolicy/AbUpdateInstaller.smali": ["installUpdateInThread()V"],
    "com/android/server/profcollect/ProfcollectForwardingService.smali": ["registerOTAObserver()V"],
    "com/android/server/recoverysystem/RecoverySystemService.smali": [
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
    "com/android/server/recoverysystem/RecoverySystemService$Injector.smali": [
        "connectService()Lcom/android/server/recoverysystem/RecoverySystemService$UncryptSocket;",
        "getBootControl()Landroid/hardware/boot/IBootControl;",
        "getUncryptPackageFileWriter()Ljava/io/FileWriter;",
        "uncryptPackageFileDelete()Z",
    ],
    "com/android/server/recoverysystem/RecoverySystemService$UncryptSocket.smali": [
        "connectService()Z",
        "sendCommand(Ljava/lang/String;)V",
    ],
    "com/android/server/recoverysystem/hal/BootControlHIDL.smali": [
        "getService()Lcom/android/server/recoverysystem/hal/BootControlHIDL;",
        "isServicePresent()Z",
        "isV1_2ServicePresent()Z",
        "markBootSuccessful()V",
        "setActiveBootSlot(I)V",
        "setSlotAsUnbootable(I)V",
        "setSnapshotMergeStatus(I)V",
    ],
    "com/android/server/locksettings/RebootEscrowManager.smali": [
        "armRebootEscrowIfNeeded()I",
        "callToRebootEscrowIfNeeded(IB[B)V",
        "clearRebootEscrow()Z",
        "clearRebootEscrowIfNeeded()V",
        "getAndClearRebootEscrowKey(Ljavax/crypto/SecretKey;Landroid/os/Handler;)Lcom/android/server/locksettings/RebootEscrowKey;",
        "loadRebootEscrowDataIfAvailable(Landroid/os/Handler;)V",
        "prepareRebootEscrow()Z",
    ],
    "com/android/server/locksettings/RebootEscrowProviderHalImpl.smali": [
        "clearRebootEscrowKey()V",
        "getAndClearRebootEscrowKey(Ljavax/crypto/SecretKey;)Lcom/android/server/locksettings/RebootEscrowKey;",
        "hasRebootEscrowSupport()Z",
        "storeRebootEscrowKey(Lcom/android/server/locksettings/RebootEscrowKey;Ljavax/crypto/SecretKey;)Z",
    ],
    "com/android/server/locksettings/RebootEscrowProviderHalImpl$Injector.smali": [
        "getRebootEscrow()Landroid/hardware/rebootescrow/IRebootEscrow;",
    ],
}

ALLOWED_ENTRY_INSNS = (
    re.compile(r'^const-string(?:/jumbo)?\s+[vp]\d+,\s+"(?:OneOS|[^"]*guest blocked[^"]*)"$'),
    re.compile(r'^const-string(?:/jumbo)?\s+[vp]\d+,\s+"OneOS:[^"]*"$'),
    re.compile(r'^const-string(?:/jumbo)?\s+[vp]\d+,\s+"guest RecoverySystemService\.[^"]*blocked"$'),
    re.compile(r"^invoke-static\s+\{[vp]\d+,\s+[vp]\d+\},\s+Landroid/util/Slog;->w\(Ljava/lang/String;Ljava/lang/String;\)I$"),
    re.compile(r"^move-result\s+[vp]\d+$"),
    re.compile(r"^const/4\s+[vp]\d+,\s+(?:0x0|-0x1)$"),
    re.compile(r"^new-instance\s+[vp]\d+,\s+Ljava/lang/IllegalStateException;$"),
    re.compile(r"^invoke-direct\s+\{[vp]\d+,\s+[vp]\d+\},\s+Ljava/lang/IllegalStateException;-><init>\(Ljava/lang/String;\)V$"),
)
RE_SUPER_INIT = re.compile(r"^invoke-direct\s+\{p0\},\s+Ljava/lang/Object;-><init>\(\)V$")
RE_TERMINATOR = re.compile(r"^(?:return(?:-void|-object|-wide)?|throw)(?:\s+[vp]\d+)?$")


def is_executable_smali(line: str) -> bool:
    s = line.strip()
    if not s or s.startswith("#") or s.startswith(":") or s.startswith("."):
        return False
    return True


def iter_method_prologue_lines(body: str):
    """Yield stripped lines inside a method after header directives/annotations."""
    in_annot = False
    seen_locals = False
    for raw in body.splitlines():
        s = raw.strip()
        if in_annot:
            if s == ".end annotation":
                in_annot = False
            continue
        if s.startswith(".annotation"):
            in_annot = True
            continue
        if not seen_locals and (not s or s.startswith((".locals", ".registers"))):
            if s.startswith((".locals", ".registers")):
                seen_locals = True
            continue
        if s.startswith((".param", ".end param", ".line")):
            continue
        yield s


def check_entry_guard(head: str, body: str, require_mark: str | None = HOST_GUARD_MARK) -> tuple[bool, str]:
    """Verify an unconditional guard sits at method entry and exits safely.

    For <init> constructors, also require Object.<init>()V before return/throw.
    """
    sig = head.split()[-1]
    is_ctor = sig.startswith("<init>(")
    saw_mark = require_mark is None
    saw_super = False
    insns = []
    for s in iter_method_prologue_lines(body):
        if not s:
            continue
        if s.startswith("#"):
            if require_mark and require_mark in s and not insns:
                saw_mark = True
            continue
        if s.startswith(":"):
            return False, f"label {s} before guard exit"
        if not saw_mark:
            return False, f"executable instruction before guard mark: {s}"
        if RE_SUPER_INIT.match(s):
            if not is_ctor:
                return False, f"unexpected super.<init>() in non-constructor {sig}"
            saw_super = True
            insns.append(s)
            continue
        if RE_TERMINATOR.match(s):
            if is_ctor and not saw_super:
                return False, f"constructor {sig} exits via {s} without calling super.<init>()"
            return True, ""
        if any(rx.match(s) for rx in ALLOWED_ENTRY_INSNS):
            insns.append(s)
            continue
        return False, f"unexpected instruction in entry guard: {s}"
    return False, f"guard in {sig} never terminated with return/throw"


def check_keystore_lock_guard(body: str) -> tuple[bool, str]:
    """Verify TrustManagerService.notifyKeystoreOfDeviceLockState blocks p2!=0."""
    lines = [s for s in iter_method_prologue_lines(body) if s]
    idx = 0
    while idx < len(lines) and lines[idx].startswith("#"):
        idx += 1
    if idx >= len(lines):
        return False, "empty method body"
    m = re.fullmatch(r"if-eqz p2, (:[\w]+)", lines[idx])
    if not m:
        return False, f"missing entry 'if-eqz p2, :label' guard (got: {lines[idx]})"
    target = m.group(1)
    idx += 1
    saw_return = False
    while idx < len(lines):
        s = lines[idx]
        if s.startswith("#"):
            idx += 1
            continue
        if s == "return-void":
            saw_return = True
            idx += 1
            continue
        if s == target:
            break
        if (
            any(rx.match(s) for rx in ALLOWED_ENTRY_INSNS)
            or re.match(r'^const-string\s+[vp]\d+,\s+"TrustManagerService"$', s)
            or re.match(r"^invoke-static\s+\{[vp]\d+,\s+[vp]\d+\},\s+Landroid/util/Slog;->i\(Ljava/lang/String;Ljava/lang/String;\)I$", s)
        ):
            idx += 1
            continue
        return False, f"unexpected instruction inside locked branch: {s}"
    if not saw_return:
        return False, "locked branch does not return-void"
    return True, ""


def is_power_or_secret_entry_guard(head: str, body: str) -> bool:
    ok, _ = check_entry_guard(head, body, require_mark=None)
    if not ok:
        return False
    return (
        "guest RecoverySystemService.setupOrClearBcb blocked" in body
        or "guest RecoverySystemService.uncrypt blocked" in body
        or "OneOS: deleteSecrets refused in the guest" in body
    )


def verify_honor_fp_consistency(root: Path) -> list[str]:
    """Fail if HonorGuestFp helper or oneos_fp_own bypass exists without verified remapping."""
    violations = []
    fp_files = []
    hsa_files = []
    bypass_files = []
    for dirpath, _, files in os.walk(root):
        for name in files:
            if not name.endswith(".smali"):
                continue
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            if rel.endswith("/com/android/server/locksettings/HonorGuestFp.smali"):
                fp_files.append(p)
            if rel.endswith("/com/android/server/biometrics/sensors/fingerprint/hidl/HidlToAidlSessionAdapter.smali"):
                hsa_files.append(p)
            txt = p.read_text(errors="replace")
            if ("oneos_fp_own" in txt or f"{FP_CLASS}->on()Z" in txt) and not rel.endswith("/HonorGuestFp.smali"):
                bypass_files.append(rel)

    if not fp_files and not bypass_files:
        return []

    if len(fp_files) != 1:
        violations.append(f"ORPHAN/MISSING HonorGuestFp.smali (found {len(fp_files)}, bypass_files={bypass_files})")
    if len(hsa_files) != 1:
        violations.append(f"HonorGuestFp present but HidlToAidlSessionAdapter.smali count={len(hsa_files)}")
        return violations

    hsa_txt = hsa_files[0].read_text(errors="replace")
    iput_muser = "iput p2, p0, Lcom/android/server/biometrics/sensors/fingerprint/hidl/HidlToAidlSessionAdapter;->mUserId:I"
    map_p2 = f"invoke-static {{p2}}, {FP_CLASS}->mapUser(I)I"
    init_ok = any(
        iput_muser in b and map_p2 in b and b.find(map_p2) < b.find(iput_muser)
        for h, b in RE_METHOD_BLOCK.findall(hsa_txt)
        if h.split()[-1].startswith("<init>(")
    )
    if not init_ok:
        violations.append("UNVERIFIED HonorGuestFp remapping: HidlToAidlSessionAdapter.<init> lacks mapUser(p2) before mUserId write")

    sag_blocks = [
        b for h, b in RE_METHOD_BLOCK.findall(hsa_txt)
        if h.split()[-1] == "setActiveGroup(ILjava/lang/String;)V"
    ]
    map_p1 = f"invoke-static {{p1}}, {FP_CLASS}->mapUser(I)I"
    map_path = f"invoke-static {{p1, p2}}, {FP_CLASS}->mapStorePath(ILjava/lang/String;)Ljava/lang/String;"
    if len(sag_blocks) != 1 or map_p1 not in sag_blocks[0] or map_path not in sag_blocks[0] or sag_blocks[0].find(map_p1) > sag_blocks[0].find(map_path):
        violations.append("UNVERIFIED HonorGuestFp remapping: HidlToAidlSessionAdapter.setActiveGroup lacks mapUser/mapStorePath")

    lss_hits = list(root.rglob("LockSettingsService.smali"))
    lss_ok = any(
        f"{FP_CLASS}->onPinVerified([B)V" in p.read_text(errors="replace")
        and f"{FP_CLASS}->hatForChallenge(J)[B" in p.read_text(errors="replace")
        for p in lss_hits
        if p.as_posix().endswith("/com/android/server/locksettings/LockSettingsService.smali")
    )
    if not lss_ok:
        violations.append("ORPHAN HonorGuestFp.smali: LockSettingsService lacks HonorGuestFp hooks")

    return violations


def parse_methods(txt: str) -> dict[str, tuple[str, str]]:
    """Map exact method signature -> (header, body)."""
    out = {}
    for head, body in RE_METHOD_BLOCK.findall(txt):
        out[head.split()[-1]] = (head, body)
    return out


def is_interface_def(rel_cls: str, prefixes: tuple[str, ...]) -> bool:
    return any(rel_cls.startswith(p) for p in prefixes)


def verify_smali_tree(root: Path) -> list[str]:
    violations = []
    files_scanned = 0
    saw_appid_15000 = False
    saw_hlinstld = False
    saw_tms = False
    seen_required_classes = set()

    for dirpath, _, files in os.walk(root):
        for name in files:
            if not name.endswith(".smali"):
                continue
            files_scanned += 1
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            rel_cls = rel.split("/", 1)[1] if "/" in rel else rel
            txt = p.read_text(errors="replace")
            lines = txt.splitlines()

            is_ivold_def = is_interface_def(rel_cls, ("android/os/IVold",))
            is_iinstalld_def = is_interface_def(rel_cls, ("android/os/IInstalld",))
            is_igk_def = is_interface_def(rel_cls, ("android/service/gatekeeper/IGateKeeperService",))
            is_iue_def = is_interface_def(rel_cls, ("android/os/IUpdateEngine",))
            is_ibootctl_def = is_interface_def(rel_cls, ("android/hardware/boot/",))
            is_bootctl_hidl_impl = rel_cls == "com/android/server/recoverysystem/hal/BootControlHIDL.smali"
            is_iescrow_def = is_interface_def(rel_cls, ("android/hardware/rebootescrow/",))
            is_installer = rel_cls == "com/android/server/pm/Installer.smali"
            is_ams = rel_cls.endswith("ActivityManagerService.smali")
            is_pms_power = rel_cls.endswith("PowerManagerService.smali")
            is_tms = rel_cls == "com/android/server/trust/TrustManagerService.smali"

            if is_installer and any(RE_HLINSTLD_STR.search(ln) for ln in lines):
                saw_hlinstld = True
            if rel_cls.endswith("AppIdSettingMap.smali") and "0x3a98" in txt:
                saw_appid_15000 = True

            # Check exact required signatures on target classes.
            methods = parse_methods(txt)
            if rel_cls in REQUIRED_SERVICE_GUARDS:
                seen_required_classes.add(rel_cls)
                for req_sig in REQUIRED_SERVICE_GUARDS[rel_cls]:
                    if req_sig not in methods:
                        violations.append(f"{rel}: MISSING required method {req_sig}")
                        continue
                    ok, reason = check_entry_guard(*methods[req_sig])
                    if not ok:
                        violations.append(f"{rel}: INVALID entry guard on {req_sig}: {reason}")

            if rel_cls == "com/android/server/recoverysystem/RecoverySystemService.smali":
                for p_sig in (
                    "setupOrClearBcb(ZLjava/lang/String;)Z",
                    "uncrypt(Ljava/lang/String;Landroid/os/IRecoverySystemProgressListener;)Z",
                    "deleteSecrets()V",
                ):
                    if p_sig not in methods:
                        violations.append(f"{rel}: MISSING required method {p_sig}")
                    elif not is_power_or_secret_entry_guard(*methods[p_sig]):
                        violations.append(f"{rel}: INVALID entry guard on {p_sig}")

            if is_tms:
                saw_tms = True
                ks_sig = "notifyKeystoreOfDeviceLockState(IZ)V"
                if ks_sig not in methods:
                    violations.append(f"{rel}: MISSING {ks_sig}")
                else:
                    ok, reason = check_keystore_lock_guard(methods[ks_sig][1])
                    if not ok:
                        violations.append(f"{rel}: UNGUARDED {ks_sig}: {reason}")

            if rel_cls == "com/android/server/BootReceiver.smali":
                if "handleAftermath" in txt:
                    violations.append(f"{rel}: UNGUARDED RecoverySystem.handleAftermath reference remains")

            # Determine which methods are strictly entry-guarded so dead code
            # after the entry exit is not reported as reachable violations.
            entry_guarded_sigs = set()
            for sig, (head, body) in methods.items():
                if HOST_GUARD_MARK in body:
                    ok, reason = check_entry_guard(head, body)
                    if ok:
                        entry_guarded_sigs.add(sig)
                    else:
                        violations.append(f"{rel}: BYPASSABLE/INVALID guard in {sig}: {reason}")
                elif is_power_or_secret_entry_guard(head, body):
                    entry_guarded_sigs.add(sig)
                elif is_tms and sig == "notifyKeystoreOfDeviceLockState(IZ)V":
                    if check_keystore_lock_guard(body)[0]:
                        entry_guarded_sigs.add(sig)

            active_tries = {}
            cur_sig = ""
            for lineno, line in enumerate(lines, 1):
                if line.startswith(".method "):
                    cur_sig = line.split()[-1]
                elif line.strip() == ".end method":
                    cur_sig = ""
                in_guarded = cur_sig in entry_guarded_sigs

                m_ts = RE_TRY_START.match(line)
                if m_ts:
                    active_tries[m_ts.group(1)] = False
                    continue
                m_te = RE_TRY_END.match(line)
                if m_te:
                    tid = m_te.group(1)
                    if tid in active_tries and not active_tries[tid]:
                        violations.append(f"{rel}:{lineno}: EMPTY TRY RANGE :try_start_{tid}..:try_end_{tid}")
                    active_tries.pop(tid, None)
                    continue
                if active_tries and is_executable_smali(line):
                    for k in active_tries:
                        active_tries[k] = True

                if not is_ivold_def:
                    m = RE_VOLD.search(line)
                    if m and m.group(1) in FORBIDDEN_VOLD:
                        violations.append(f"{rel}:{lineno}: FORBIDDEN IVold.{m.group(1)}")

                if RE_INSTALLD_STR.search(line):
                    if is_installer:
                        violations.append(f'{rel}:{lineno}: FORBIDDEN host "installd" string in Installer.smali')
                    else:
                        window = "\n".join(lines[lineno:lineno + 10])
                        if RE_SVC_MGR.search(window):
                            violations.append(f'{rel}:{lineno}: FORBIDDEN host "installd" ServiceManager lookup')

                m_svc = RE_DANGEROUS_SVC_STR.search(line)
                if m_svc and not in_guarded:
                    window = "\n".join(lines[lineno:lineno + 10])
                    if RE_SVC_MGR.search(window):
                        violations.append(f'{rel}:{lineno}: UNGUARDED ServiceManager lookup for "{m_svc.group(1)}" in {cur_sig}')

                if RE_REFLECT_SVC.search(line) and not in_guarded:
                    violations.append(f"{rel}:{lineno}: REFLECTIVE ServiceManager lookup in {cur_sig}")
                if RE_GK_SVC_STR.search(line) and rel_cls not in ALLOWED_GK_SVC_CLASSES and not in_guarded:
                    violations.append(f"{rel}:{lineno}: REFLECTIVE/UNEXPECTED GateKeeper service lookup in {cur_sig}")

                if not is_iinstalld_def:
                    m = RE_INSTALLD.search(line)
                    if m and m.group(1) in FORBIDDEN_INSTALLD_ALWAYS:
                        violations.append(f"{rel}:{lineno}: FORBIDDEN IInstalld.{m.group(1)}")
                    if not is_installer:
                        if m and m.group(1) in FORBIDDEN_INSTALLD_PER_APP:
                            violations.append(f"{rel}:{lineno}: FORBIDDEN IInstalld.{m.group(1)} outside Installer.smali")
                        if RE_INSTALLD_AS_IFACE.search(line):
                            violations.append(f"{rel}:{lineno}: UNPROXIED IInstalld$Stub.asInterface")

                m = RE_KEYSTORE.search(line)
                if m and m.group(1) in FORBIDDEN_KEYSTORE and not in_guarded:
                    violations.append(f"{rel}:{lineno}: FORBIDDEN AndroidKeyStoreMaintenance.{m.group(1)}")

                if RE_KS_AUTH_ONLOCKED.search(line) and not in_guarded:
                    violations.append(f"{rel}:{lineno}: UNGUARDED KeyStoreAuthorization.onDeviceLocked in {cur_sig}")

                if not is_igk_def:
                    m = RE_GK.search(line)
                    if m and m.group(1) in FORBIDDEN_GATEKEEPER:
                        violations.append(f"{rel}:{lineno}: FORBIDDEN IGateKeeperService.{m.group(1)}")

                if RE_WIPE.search(line) and not in_guarded:
                    violations.append(f"{rel}:{lineno}: FORBIDDEN RecoverySystem.rebootPromptAndWipeUserData")

                if RE_SECRETKEEPER_DEL.search(line):
                    violations.append(f"{rel}:{lineno}: FORBIDDEN ISecretkeeper.deleteAll")

                if is_ams and RE_COMMIT.search(line):
                    violations.append(f"{rel}:{lineno}: FORBIDDEN AMS IStorageManager.commitChanges")

                if is_pms_power and RE_POWERCTL.search(line):
                    violations.append(f"{rel}:{lineno}: FORBIDDEN PowerManagerService sys.powerctl")

                if RE_RECOVERY_DANGER.search(line) and not in_guarded:
                    violations.append(f"{rel}:{lineno}: UNGUARDED RecoverySystem call in {cur_sig}")
                if not is_iue_def and RE_UPDATE_ENGINE.search(line) and not in_guarded:
                    violations.append(f"{rel}:{lineno}: UNGUARDED UpdateEngine path in {cur_sig}")
                if (
                    not is_ibootctl_def
                    and not is_bootctl_hidl_impl
                    and RE_BOOTCTL_CALL.search(line)
                    and not in_guarded
                ):
                    violations.append(f"{rel}:{lineno}: UNGUARDED BootControl call in {cur_sig}")
                if not is_iescrow_def and RE_REBOOT_ESCROW_CALL.search(line) and not in_guarded:
                    violations.append(f"{rel}:{lineno}: UNGUARDED RebootEscrow HAL call in {cur_sig}")

    for cls in sorted(REQUIRED_SERVICE_GUARDS):
        if cls not in seen_required_classes:
            violations.append(f"MISSING required class {cls}")
    if not saw_tms:
        violations.append("MISSING TrustManagerService.smali")
    if not saw_hlinstld:
        violations.append('MISSING Installer.smali "hlinstld" service binding (host installd isolation missing!)')
    if not saw_appid_15000:
        violations.append("MISSING AppIdSettingMap 0x3a98 (15000) UID offset (host keystore2 isolation missing!)")

    violations.extend(verify_honor_fp_consistency(root))

    print(f"[GuardVerifier] Scanned {files_scanned} smali files -> {len(violations)} violations (hlinstld={saw_hlinstld}, uid15000={saw_appid_15000})")
    return violations


def verify_framework_tree(root: Path) -> list[str]:
    violations = []
    files_scanned = 0
    saw_recovery = False
    saw_update = False
    saw_update_stable = False
    recovery_names_set = set(RECOVERY_DANGER_NAMES)

    for dirpath, _, files in os.walk(root):
        for name in files:
            if not name.endswith(".smali"):
                continue
            files_scanned += 1
            p = Path(dirpath) / name
            rel = str(p.relative_to(root))
            rel_cls = rel.split("/", 1)[1] if "/" in rel else rel
            txt = p.read_text(errors="replace")
            lines = txt.splitlines()
            methods = parse_methods(txt)

            is_recovery = rel_cls == "android/os/RecoverySystem.smali"
            is_update = rel_cls == "android/os/UpdateEngine.smali"
            is_update_stable = rel_cls == "android/os/UpdateEngineStable.smali"
            is_iue_def = is_interface_def(rel_cls, ("android/os/IUpdateEngine",))
            is_irs_def = is_interface_def(rel_cls, ("android/os/IRecoverySystem",))
            is_ibootctl_def = is_interface_def(rel_cls, ("android/hardware/boot/",))
            is_bootctl_hidl_impl = rel_cls == "com/android/server/recoverysystem/hal/BootControlHIDL.smali"
            is_iescrow_def = is_interface_def(rel_cls, ("android/hardware/rebootescrow/",))

            if is_recovery:
                saw_recovery = True
            if is_update:
                saw_update = True
            if is_update_stable:
                saw_update_stable = True

            entry_guarded_sigs = set()
            for sig, (head, body) in methods.items():
                mname = sig.split("(", 1)[0]
                must_guard = False
                if is_recovery:
                    must_guard = (
                        mname in recovery_names_set
                        or "->bootCommand(" in body
                        or "->rebootRecoveryWithCommand(" in body
                        or "Landroid/os/IRecoverySystem;->" in body
                        or '"vold"' in body
                    )
                elif is_update:
                    must_guard = sig == "<init>()V" or mname == "bind" or "Landroid/os/IUpdateEngine;->" in body
                elif is_update_stable:
                    must_guard = sig == "<init>()V" or mname == "bind" or "Landroid/os/IUpdateEngineStable;->" in body

                if must_guard or HOST_GUARD_MARK in body:
                    ok, reason = check_entry_guard(head, body)
                    if ok:
                        entry_guarded_sigs.add(sig)
                    else:
                        violations.append(f"{rel}: INVALID/MISSING entry guard on {sig}: {reason}")

            # Scan the entire framework tree for unguarded callers and lookups.
            cur_sig = ""
            in_annotation = False
            for lineno, line in enumerate(lines, 1):
                stripped = line.strip()
                if in_annotation:
                    if stripped == ".end annotation":
                        in_annotation = False
                    continue
                if stripped.startswith(".annotation"):
                    in_annotation = True
                    continue
                if line.startswith(".method "):
                    cur_sig = line.split()[-1]
                elif stripped == ".end method":
                    cur_sig = ""
                if cur_sig in entry_guarded_sigs:
                    continue

                if not is_recovery and RE_RECOVERY_DANGER.search(line):
                    violations.append(f"{rel}:{lineno}: UNGUARDED RecoverySystem call in {cur_sig}")
                if not is_update and not is_update_stable and not is_iue_def and RE_UPDATE_ENGINE.search(line):
                    violations.append(f"{rel}:{lineno}: UNGUARDED UpdateEngine/Stable path in {cur_sig}")
                if not is_recovery and not is_irs_def and "Landroid/os/IRecoverySystem;->" in line:
                    violations.append(f"{rel}:{lineno}: UNGUARDED IRecoverySystem call in {cur_sig}")
                if not is_ibootctl_def and RE_BOOTCTL_CALL.search(line):
                    violations.append(f"{rel}:{lineno}: UNGUARDED BootControl call in {cur_sig}")
                if not is_iescrow_def and RE_REBOOT_ESCROW_CALL.search(line):
                    violations.append(f"{rel}:{lineno}: UNGUARDED RebootEscrow HAL call in {cur_sig}")
                if RE_KS_AUTH_ONLOCKED.search(line):
                    violations.append(f"{rel}:{lineno}: UNGUARDED KeyStoreAuthorization.onDeviceLocked in {cur_sig}")

                m_svc = RE_DANGEROUS_SVC_STR.search(line)
                if m_svc:
                    window = "\n".join(lines[lineno:lineno + 10])
                    if RE_SVC_MGR.search(window):
                        violations.append(f'{rel}:{lineno}: UNGUARDED ServiceManager lookup for "{m_svc.group(1)}" in {cur_sig}')

    if not saw_recovery:
        violations.append("framework.jar: MISSING android/os/RecoverySystem.smali")
    if not saw_update:
        violations.append("framework.jar: MISSING android/os/UpdateEngine.smali")
    if not saw_update_stable:
        violations.append("framework.jar: MISSING android/os/UpdateEngineStable.smali")

    print(f"[GuardVerifier] Scanned {files_scanned} framework smali files -> {len(violations)} violations")
    return violations


def main():
    if len(sys.argv) not in (2, 3):
        print(f"Usage: {sys.argv[0]} [--framework] <unpacked_smali_root>", file=sys.stderr)
        sys.exit(2)
    framework = len(sys.argv) == 3 and sys.argv[1] == "--framework"
    root = Path(sys.argv[2] if framework else sys.argv[1])
    if not root.is_dir():
        print(f"ERROR: not a directory: {root}", file=sys.stderr)
        sys.exit(2)
    violations = verify_framework_tree(root) if framework else verify_smali_tree(root)
    if violations:
        for v in violations[:50]:
            print("  FAIL:", v, file=sys.stderr)
        if len(violations) > 50:
            print(f"  ... and {len(violations) - 50} more", file=sys.stderr)
        sys.exit(1)
    print("[GuardVerifier] PASS: 0 forbidden call sites, 0 empty try ranges.")
    sys.exit(0)


if __name__ == "__main__":
    main()
