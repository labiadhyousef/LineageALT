# Safety Guards & Isolated Lock/UDFPS Patchers

This document summarizes the smali-level safety patches applied to the Guest
GSI's `services.jar` and `framework.jar` by `patcher/build_overlays.py` and
verified independently by `patcher/guard_verifier.py`.

## Fail-Closed Verification Gate

Before `services_patched.jar` or `framework_patched.jar` is reassembled,
`patcher/guard_verifier.py` scans **every** smali file in the decompiled tree
and aborts the build if any forbidden call survives (`0 violations` required):

- `python3 patcher/guard_verifier.py <smali_services>` — services.jar mode.
- `python3 patcher/guard_verifier.py --framework <smali_framework>` —
  framework.jar mode (RecoverySystem, UpdateEngine, boot-control,
  reboot-escrow, KeyStoreAuthorization lock reports, dangerous
  ServiceManager lookups).

Every guard script is required to exit 0; `patcher/build_overlays.py` treats
each script in its `mandatory` set as fail-closed (a non-zero exit aborts the
build). A guard script that patches nothing on Android 15 fails the build.

## Components in `patcher/guards/`

### 1. Host-Protection Safety Guards (mandatory, pure Python stdlib)

- `honor_storage_guards.py` — Global neutralizer for every
  `RecoverySystem.rebootPromptAndWipeUserData` call; early-return in
  `UserDataPreparer.destroyUserDataLI`; strips destructive `IVold`,
  `AndroidKeyStoreMaintenance`, and bulk `IInstalld` calls while allowing
  per-app `Installer.smali` RPCs strictly to the isolated Guest `hlinstld`.
- `guest_app_id_offset.py` — Offsets Guest app IDs (`>=15000`) to avoid UID
  collisions with Host packages.
- `guest_no_vold_keys.py` — Prevents Guest from calling destructive `IVold`
  encryption/key operations.
- `guest_no_gatekeeper.py` — Blocks Guest from modifying Host `User 0`
  Gatekeeper credentials/handles.
- `guest_power_guards.py` — Guards `ActivityManagerService.commitChanges`,
  `ShutdownThread` entry points, `PowerManagerService` `sys.powerctl`, and
  `RecoverySystemService.setupOrClearBcb` / `uncrypt`.
- `guest_no_sysrq_crash.py` — Disables accidental SysRq crash triggers from
  Guest.
- `guest_no_biometric_remove.py` — Blocks destructive biometric removal RPCs
  against Host templates.
- `guest_no_biometric_cleanup.py` — Blocks Guest from deleting Host biometric
  templates.
- `guest_no_new_users.py` — Prevents creating secondary Android users that
  could collide with Host storage.
- `guest_no_apex_installs.py` — Prevents Guest from staging/installing APEX
  updates onto Host partitions.
- `guest_pdb_readonly.py` — Forces PersistentDataBlock read-only so
  FRP/bootloader metadata is never altered.
- `guest_own_idmap.py` — Isolates RRO `idmap2` calls inside Guest.
- `guest_no_wipe_secrets.py` — Drops `wipeSecrets` / factory-reset secret-wiping
  paths and guards destructive-secret calls in `RecoverySystemService`.
- `guest_no_keystore_lock.py` — Blocks
  `TrustManagerService.notifyKeystoreOfDeviceLockState` from reporting guest
  lock state to the host `KeyStoreAuthorization.onDeviceLocked`. Mandatory and
  independent of optional guest screen-lock support.
- `guest_a15_host_safety.py` — Fail-closed Android 15 guards for recovery,
  update, and reboot-escrow entry points in `services.jar` and `framework.jar`
  (see the audit below).
- `guest_own_vold.py` — Redirects the two A15 Guest `IVold` lookups to the
  isolated `gvld` (`vold_patched`). Rejects any remaining wipe call.

In `build_overlays.py`, `ISecretkeeper.deleteAll()` is also NOPed out in both
`RecoverySystemService` and the `ISecretkeeper$Stub` interface definition.

### 2. Optional / feature-gated patchers

- `guest_pdb_init_survives.py` — Runs on every build (in the patch list) but is
  not in the `mandatory` set. It only changes guest boot robustness: the
  `PersistentDataBlockService` start task catches a `RuntimeException` from
  `automaticallyDeactivateFrpIfPossible()` and still calls `signalInitDone()`.
  If skipped, the host FRP partition is still protected by
  `guest_pdb_readonly.py`; the risk is a guest `system_server` init timeout
  (`PersistentDataBlockService init timeout`), not host data loss.
- `guest_local_lock.py` + `OneOSGuestLock.java` — Guest-only PIN/pattern/password
  lock stored in guest `/data/system`. Not in the `mandatory` set because it
  protects no host data; it is optional guest screen-lock support. Its
  host-keystore lock-report drop is now independently mandatory in
  `guest_no_keystore_lock.py`.
- `honor_guest_fp.py` + `HonorGuestFp.java` + `guest_fp_own_cleanup.py` — Only
  used when `HL_ENABLE_HONOR_FP=1` (Honor 400 profile assets). When the flag is
  0 they are skipped and nothing touches host fingerprint state. If enabled,
  `guest_fp_own_cleanup.py` restricts guest cleanup to its own `gid=90`
  templates.
- `guest_no_update_engine.py` — Legacy Pixel/NothingOS
  `StorageManagerService` field patch. It is superseded on Android 15 by
  `guest_a15_host_safety.py`, which guards every `UpdateEngine` /
  `UpdateEngineStable` call site and constructor in `services.jar` and
  `framework.jar`.

## Fail-closed verification

- `patcher/guard_verifier.py` enforces the exact entry-guarded methods
  (`REQUIRED_SERVICE_GUARDS`) and scans all call sites.
- `patcher/tests/test_a15_framework_fixes.py` contains positive and negative
  tests: unguarded trees must fail, guarded trees must pass, mismatched files
  must fail closed.
- Full build: `services_patched.jar` and `framework_patched.jar` produced with
  `GuardVerifier ... 0 violations`.

## A15 host-safety guard audit (`guest_a15_host_safety.py`)

Every path below is blocked **at method entry** (log + safe return/throw) before
it can reach a shared service. The listed line is the A15 original smali site.

### services.jar

| Class / method | A15 site | What it protects |
|---|---|---|
| `MasterClearReceiver$1.run()V` | `rebootWipeUserData` call at original `MasterClearReceiver$1.smali:160` | Factory reset / master clear from guest |
| `FactoryResetter.factoryResetInternalUnchecked()V` | `rebootWipeUserData` at `FactoryResetter.smali:335` | Device-policy factory reset |
| `NonAbUpdateInstaller.installUpdateInThread()V` | `installPackage` at `NonAbUpdateInstaller.smali:28` | Non-A/B OTA install / recovery boot |
| `ShutdownThread$7.run()V` | `processPackage` at `ShutdownThread$7.smali:101` | Reboot-time OTA application |
| `AbUpdateInstaller` (`applyPayload`, `buildBoundUpdateEngine`, `installUpdateInThread`) + `$DelegatingUpdateEngineCallback.onPayloadApplicationComplete` | `UpdateEngine` references | A/B OTA payload to host updater |
| `ProfcollectForwardingService.registerOTAObserver()V` | `UpdateEngine` references | Binding a callback to host update_engine |
| `BootReceiver.logBootEvents` call site | `RecoverySystem.handleAftermath` at `BootReceiver.smali:2484` | Reading/deleting recovery/uncrypt files at boot |
| `RecoverySystemService` (16 methods: `armRebootEscrow`, `rebootWithLskfImpl`, `allocateSpaceForUpdate`, `checkAndWaitForUncryptService`, `clearBcb`, `clearLskf`, `isLskfCaptured`, `onPreparedForReboot`, `onShellCommand`, `onSystemServicesReady`, `rebootRecoveryWithCommand`, `rebootWithLskf`, `rebootWithLskfAssumeSlotSwitch`, `requestLskf`, `setupBcb`, `verifySlotForNextBoot`) | e.g. `setupOrClearBcb:1819`, `uncrypt:3435`, `armRebootEscrow:283`, `clearLskf:2804`, `requestLskf:3250`, `rebootWithLskf:3217`, `rebootWithLskfImpl:1268` | BCB writes, LSKF capture/clear, recovery reboot, boot slot checks |
| `RecoverySystemService$Injector` (4 methods) | boot control / uncrypt socket / uncrypt file writer | Host boot-control HAL and uncrypt service |
| `RecoverySystemService$UncryptSocket` (`connectService`, `sendCommand`) | uncrypt socket | Host uncrypt command channel |
| `BootControlHIDL` (7 methods) | `IBootControl` calls | Boot slot / merge-status changes |
| `RebootEscrowManager` (7 methods) | `IRebootEscrow` / escrow state | Host reboot-escrow data |
| `RebootEscrowProviderHalImpl` (4 methods) + `$Injector.getRebootEscrow` | `IRebootEscrow` HAL | Host reboot-escrow key store/clear |

### framework.jar

| Class | Guarded | What it protects |
|---|---|---|
| `android.os.RecoverySystem` | 38 methods, including `rebootPromptAndWipeUserData:1703`, `bootCommand:216`, `installPackage:833/850`, `processPackage:1499/1519`, `rebootWipeUserData:2154/2175/2192`, `rebootRecoveryWithCommand:1909`, and every method name in `RECOVERY_DANGER_NAMES` plus any `IRecoverySystem` call | Direct wipe / recovery / OTA APIs available to guest apps |
| `android.os.UpdateEngine` | 17 methods (`<init>`, `bind`, all `IUpdateEngine` calls) | Guest apps staging OTA payloads |
| `android.os.UpdateEngineStable` | 5 methods (`<init>`, `bind`, `IUpdateEngineStable` calls) | Stable-channel OTA |
| `android.security.KeyStoreAuthorization.onDeviceLocked(I[JZ)I` | 1 method (original line 209) | Guest lock state dropping host user 0 keys |
| `android.app.SystemServiceRegistry$38.createService` | 1 method (`getServiceOrThrow("recovery")`) | Removing guest access to the recovery binder service handle |

### Remaining limit

This closes wipe/recovery/update paths inside the guest's own patched
`services.jar` and `framework.jar`. It does **not** stop a guest process that
still runs in permissive `ksu` from reaching host Binder services or host
devices directly. That boundary is the guest confinement work described in
`SECURITY.md`; the guest must not boot until it is designed, implemented, and
verified.

## Java → Smali Rule

`OneOSGuestLock.java` and `HonorGuestFp.java` must each remain a **single
top-level class with no inner classes or lambdas**. `patcher/build_overlays.py`
(`compile_java_to_smali`) compiles them at build time with a fail-closed
**`1 class, 1 smali`** check under `work/compiled_smali/`. Generated `.smali`
files are never committed to Git.
