# Early-Boot Confidential VM Guest Attestation

A production-grade, secure early-boot security agent designed for `initrd` execution inside guest Confidential VMs (Intel TDX / AMD SEV-SNP). It communicates directly with hardware-root-of-trust interfaces to securely acquire platform quotes and decrypt root storage volumes.

---

## 🌟 Why This Matters (The Security Importance)

Confidential Computing (Intel TDX / AMD SEV-SNP) introduces hardware-enforced memory encryption to protect data-in-use from malicious hypervisors or physical physical-probe attacks. However, VM memory isolation is only effective if the guest OS booting into memory is authenticated:
* **The Untrusted Hypervisor Vector**: In cloud environments, the guest is launched by an untrusted host hypervisor. A compromised host could modify the early boot filesystem (`initrd`), inject malware, or alter root credentials before the guest filesystem even boots.
* **Hardware-Anchored Unsealing**: By executing hardware attestation *before* mounting the root disk or unlocking system volumes, the guest forces the platform to cryptographically prove that the guest memory, kernel configurations, and boot code are exactly as expected (no tampering). Only after successful hardware verification are the disk decryption keys retrieved and decrypted inside guest enclave memory, completely locking out rogue host hypervisors.

---

## 🏛️ System Architecture

This tool secures the guest-to-hypervisor boundary before mounting untrusted storage volumes or starting user workloads, resolving the "early boot guest trust" challenge.

```text
  Guest initrd (User Space)         Linux Guest Driver           Intel TDX Module
            │                               │                           │
            │─── open & ioctl(GET_REPORT) ─►│                           │
            │    (with transient Nonce)     │─── TDCALL [TDG.MR.RPT] ──►│
            │                               │◄── signed Hardware Quote ─│
            │◄── return TDX Report struct ──│                           │
            │                                                           │
            │──────────────────── POST Attestation Quote ───────────────┼───► Remote KMS
            │◄─────────────────── return Unsealed Disk Key ─────────────┼───  (Verify & Decrypt)
            │
    [Mount LUKS Root File System]
```

---

## 📁 File Structure

*   **`tdx_attestation.c`**: Production C program implementing secure guest-to-hardware communications. It utilizes `ioctl` interfaces bound to `/dev/tdx_guest` to invoke CPU attestation commands safely.

---

## 📋 Prerequisites & Hardware Requirements

*   **Platform Support**: Intel 3rd/4th Gen Xeon Scalable Processors (or newer) with enabled **Trust Domain Extensions (TDX)**.
*   **Linux Guest Configuration**: Guest kernel must expose `/dev/tdx_guest` (`CONFIG_INTEL_TDX_GUEST=y`).

---

## 🛠️ Compilation and Usage

### Compile the Attestation Tool
Compile the application with maximum warning assertions:
```bash
gcc -Wall -Wextra -O2 -o tdx_attestation tdx_attestation.c
```

### Run Hardware Query
Execute the compiled binary:
```bash
./tdx_attestation
```

### Expected Output
*   **Inside compatible CVM environment**: Successfully outputs the signed platform attestation quote.
*   **Inside non-CVM / local host testing**: Gracefully logs missing interface drivers and aborts key negotiations with code `EX_TEMPFAIL` (75):
```text
[2026-06-27 10:03:29] [INFO] Starting CVM Early Boot Security Agent v2.0.0
[2026-06-27 10:03:29] [INFO] Opening kernel TDX guest module interface at '/dev/tdx_guest'...
[2026-06-27 10:03:29] [ERROR] Failed to open CVM guest device interface: No such file or directory
[2026-06-27 10:03:29] [WARN] Attestation context could not be retrieved from platform security processors.
[2026-06-27 10:03:29] [WARN] Falling back to pre-seeded secrets if configured, or halting initialization...
```
