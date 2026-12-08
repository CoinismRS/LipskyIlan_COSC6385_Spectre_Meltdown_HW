# Experiments with Meltdown and Spectre Attacks

**Author:** Ilan Lipsky
**Date:** December 2026

This report documents an experiment reproducing the Meltdown and Spectre proof-of-concept
attacks on a cloud virtual machine, as required by the assignment. It covers how the two
attacks work, the experiment setup and the problems encountered along the way, the results
obtained, and a discussion of how the attacks are mitigated in software and hardware.

**Summary of findings:** On the CPU behind the test instance (an Intel Xeon Platinum 8259CL,
Cascade Lake), **Meltdown is fixed in hardware and could not be reproduced**, while the
**Spectre proof-of-concept succeeded** in leaking a secret from memory that a normal bounds
check should have protected. This mirrors the outcome of the reference example report: newer
silicon closes Meltdown, but Spectre remains a live risk.

---

## 1. How Both Attacks Work

Meltdown and Spectre are **transient-execution (side-channel) attacks**. They abuse performance
features that are fundamental to modern CPUs — out-of-order execution, speculative execution,
and caching — to leak data that the program should never have been able to read. The leak does
not happen through a normal, architecturally visible instruction; instead it happens through a
**microarchitectural side effect** (the state of the CPU cache) left behind by instructions the
CPU executed speculatively and then discarded.

Both attacks share a common two-stage shape:

1. **Transient access.** Trick the CPU into *speculatively* performing an operation it should not
   — reading a byte of forbidden memory, or taking a branch it should not have taken. The CPU
   later realizes the mistake and rolls back the *architectural* result (registers, flags), so
   from the program's point of view nothing happened.
2. **Covert channel recovery.** The rolled-back operation still leaves a trace in the **cache**.
   By using the secret byte as an index into an array and then timing how fast each array line
   loads afterward (a technique called **Flush+Reload**), the attacker learns which line was
   cached — and therefore the value of the secret byte. The data "escapes" the rollback through
   timing.

### A. Meltdown (CVE-2017-5754, "rogue data cache load")

Meltdown exploits the fact that, on affected Intel CPUs, an out-of-order load instruction can
read a kernel memory address **before** the CPU finishes checking that the user process is
allowed to access it. The permission check eventually fails and raises an exception, but by then
the forbidden value has already been used — speculatively — to index an attacker-controlled
probe array. The exception is caught or suppressed, the architectural state is cleaned up, and
the attacker recovers the value through the cache timing side channel.

The consequence is severe: a normal user program can read **arbitrary kernel memory**, breaking
the fundamental isolation between user space and the operating system kernel. Meltdown is caused
by the privilege check and the memory load being effectively reordered in the pipeline.

### B. Spectre (CVE-2017-5753 / CVE-2017-5715)

Spectre attacks **speculative execution around branches** rather than the user/kernel permission
boundary. The CPU's branch predictor guesses the outcome of a branch and runs ahead on the
predicted path before the condition is actually resolved. An attacker first *trains* the
predictor to expect a particular outcome, then supplies an input that makes the guess wrong.
During the window before the CPU detects the misprediction and unwinds, it speculatively executes
instructions that access and leak data — again recovered through the cache side channel.

Two classic variants:

- **Variant 1 — Bounds Check Bypass (CVE-2017-5753).** The predictor is trained so that a
  bounds-checked array access speculatively proceeds *past* the end of the array, reading
  out-of-bounds memory. This is the variant reproduced in this experiment.
- **Variant 2 — Branch Target Injection (CVE-2017-5715).** The attacker poisons the indirect
  branch predictor so the victim speculatively jumps to an attacker-chosen "gadget" that leaks
  data.

Unlike Meltdown, Spectre does not cross the user/kernel privilege boundary directly; it tricks a
victim into leaking its *own* accessible memory. That makes it harder to fix, because it exploits
correct, by-design branch prediction rather than a specific permission-check flaw — which is
exactly why Spectre remained reproducible in this experiment while Meltdown did not.

---

## 2. Experiment Setup and Experiences

### Environment

| Component | Value |
|---|---|
| Platform | AWS EC2, **t3.micro**, region us-east-2 (Ohio) |
| CPU | **Intel Xeon Platinum 8259CL @ 2.50GHz** (Cascade Lake), family 0x6 model 0x55 stepping 0x7 |
| Microcode | 0x5003901 (latest available) |
| OS | Ubuntu Server 24.04 LTS (x86_64) |
| Kernel | Linux 7.0.0-1021-aws |
| Mitigations | Disabled at boot via `mitigations=off nopti` |
| Client | Windows 11 + OpenSSH (PowerShell) |

A cloud VM was chosen instead of a local virtual machine. The instance ran on shared AWS
hardware but the proof-of-concept code only ever read the **instance's own memory**, so the
experiment was fully self-contained and did not touch AWS infrastructure or any other tenant.

### Tools used

- [`speed47/spectre-meltdown-checker`](https://github.com/speed47/spectre-meltdown-checker) — a
  script that reports which CVEs the system is vulnerable to.
- [`flxwu/spectre-attack-demo`](https://github.com/flxwu/spectre-attack-demo) — Spectre Variant 1
  proof of concept.
- [`IAIK/meltdown`](https://github.com/IAIK/meltdown) — the original Meltdown proof of concept
  from the paper's authors.

### Procedure

1. Launched the EC2 instance and connected over SSH.
2. Installed build tools (`build-essential`, `git`).
3. Disabled CPU mitigations at the kernel command line and rebooted.
4. Ran `spectre-meltdown-checker` to establish which attacks the CPU was exposed to.
5. Built and ran the Spectre proof of concept.
6. Built and ran the Meltdown proof of concept.

### Problems encountered and how they were fixed

| # | Problem | Cause | Fix |
|---|---|---|---|
| 1 | **EC2 "Failed to connect to your instance"** in the browser (EC2 Instance Connect). | The security group allowed SSH only from *my* IP, but the browser Instance Connect service connects from an AWS-owned IP range, which was blocked. | Connected with a local terminal over SSH instead, using the key pair — that traffic comes from my own (allowed) IP. |
| 2 | **`chmod: command not recognized`** on Windows. | `chmod` is a Linux/macOS command; Windows PowerShell does not have it. | Locked the key's permissions with Windows `icacls` instead. |
| 3 | **`UNPROTECTED PRIVATE KEY FILE` / `Bad permissions ... BUILTIN`**, key ignored. | The `.pem` file was still readable by the Windows `BUILTIN` group, which OpenSSH refuses. | `icacls cpu_meltdown.pem /reset` → `/inheritance:r` → `/grant:r "<user>:R"` to strip inherited permissions and grant only my account. |
| 4 | **`mitigations=off` did not take effect** — `/proc/cmdline` still showed the defaults after editing `/etc/default/grub` and rebooting. | Ubuntu cloud images load `/etc/default/grub.d/50-cloudimg-settings.cfg` *after* `/etc/default/grub`, overwriting the kernel command line. | Added a higher-priority drop-in, `/etc/default/grub.d/99-mitigations.cfg`, appending the flags; then `update-grub` and reboot. Verified with `cat /proc/cmdline`. |
| 5 | **`make: No targets specified and no makefile found`** for the Spectre demo. | That repository ships no Makefile. | Compiled the source directly: `gcc -std=c99 -O0 -o spectre spectre.c` (`-O0` is required so the compiler does not optimize away the speculative pattern). |
| 6 | **The Meltdown `reliability` test never terminated** (still running after 3 hours). | The tool loops indefinitely by design, continuously reporting a running success rate. | Observed that the success rate stayed at ~0%, then stopped it manually with `Ctrl+C`. |

### Does it work at the end?

- **Spectre — yes.** The proof of concept reliably leaked a secret string from memory.
- **Meltdown — no.** The proof of concept built and ran, but could not read protected memory,
  because this CPU generation fixes Meltdown in hardware (see Results).

---

## 3. Results

### 3.1 Vulnerability checker

`spectre-meltdown-checker` reported the CPU as vulnerable to the Spectre variants but **not** to
Meltdown. Note the tool's summary uses `KO` = vulnerable (red) and `OK` = mitigated (green).

| CVE | Attack | Status |
|---|---|---|
| CVE-2017-5753 | Spectre Variant 1 (bounds check bypass) | **VULNERABLE (KO)** |
| CVE-2017-5715 | Spectre Variant 2 (branch target injection) | **VULNERABLE (KO)** |
| CVE-2017-5754 | **Meltdown** (rogue data cache load) | **NOT VULNERABLE (OK)** — "CPU vendor reported model as not affected" |
| CVE-2018-3639 | Spectre Variant 4 (speculative store bypass) | **VULNERABLE (KO)** |

The checker explicitly noted that Meltdown is closed in silicon on this CPU (the `RDCL_NO` bit),
so no operating-system mitigation is even required for it.

> **Screenshot:** `screenshots/checker-summary.png`
>
> ![Checker summary](screenshots/checker-summary.png)

### 3.2 Spectre proof of concept — SUCCESS

Compiled and run with:

```bash
gcc -std=c99 -O0 -o spectre spectre.c
./spectre
```

The program recovered the protected secret string one byte at a time through the cache timing
side channel. Each byte was read with a high confidence `score` (≈999) against a near-zero
"second best", indicating a clean, unambiguous leak. The recovered secret was:

```
This is some sample sensitive data
```

This confirms the checker's `CVE-2017-5753: KO` result: Spectre Variant 1 works on this CPU.

> **Screenshot:** `screenshots/spectre-result.png`
>
> ![Spectre proof of concept output](screenshots/spectre-result.png)

### 3.3 Meltdown proof of concept — BLOCKED

The Meltdown toolkit built cleanly. `./test` passed (`Expect` matched `Got`), which only confirms
the toolkit's cache covert-channel plumbing works — it reads a value the process is *allowed* to
read, and is **not** itself a demonstration of reading kernel memory.

The decisive test, `./reliability`, measures the success rate of reading **protected** memory:

```
[/] Success rate: 0.03% (read 3223 values)
```

At **0.03%** the attack is failing on essentially every attempt — this is measurement noise, not
a real leak. On a genuinely vulnerable CPU this figure reaches ~99% (the reference example report
measured 99.79%). This is direct evidence that Meltdown is **blocked by the hardware fix** on this
Cascade Lake CPU, even with all operating-system mitigations disabled.

> **Screenshot:** `screenshots/meltdown-reliability.png`
>
> ![Meltdown reliability output](screenshots/meltdown-reliability.png)

### 3.4 Result summary

| Attack | Expected (unmitigated) | Observed | Conclusion |
|---|---|---|---|
| Spectre v1 | Leaks secret | Leaked `This is some sample sensitive data` | **Works** |
| Meltdown | Leaks kernel memory | 0.03% success (noise) | **Blocked in hardware** |

---

## 4. Discussion: How These Attacks Are Fixed

Because Meltdown and Spectre exploit hardware behavior, mitigation happens at several layers.

### Software / operating-system level

- **Kernel Page-Table Isolation (KPTI / PTI).** The primary software defense against Meltdown.
  It unmaps nearly all kernel memory from the page tables used while running in user mode, so a
  speculative out-of-bounds load has nothing to read. It carries a performance cost from the extra
  page-table switches on every system call.
- **Retpoline.** A compiler technique that replaces indirect branches with a construct ("return
  trampoline") the CPU cannot speculate through, defeating Spectre Variant 2.
- **Microcode-assisted controls — IBRS, IBPB, STIBP.** CPU-vendor microcode updates add
  instructions/flags that restrict or flush the branch predictors across privilege and thread
  boundaries, used by the kernel to harden against Spectre v2.
- **Speculative Store Bypass Disable (SSBD).** A microcode/kernel control that mitigates Spectre
  Variant 4.
- **Serializing barriers (`lfence`).** Developers can insert a speculation barrier after a bounds
  check in sensitive code to stop Spectre Variant 1 speculation past that point. The kernel also
  adds array-index masking in hot paths.
- **Application-level isolation.** Browsers adopted **Site Isolation** and reduced timer precision
  so that web content cannot build the high-resolution cache timer a Spectre attack needs.
- **`mitigations=on`.** Simply leaving the kernel's default mitigations enabled (the opposite of
  what was done in this experiment) activates the appropriate set automatically. This experiment
  had to *disable* them with `mitigations=off` to observe Spectre at all.

### Hardware level

- **In-silicon Meltdown fix (demonstrated here).** From Cascade Lake onward, Intel reordered the
  permission check so that a load to a page the process cannot access does not forward speculative
  data. The CPU advertises this with the `RDCL_NO` capability bit — which is exactly why the
  Meltdown proof of concept failed on this instance.
- **Enhanced IBRS (eIBRS).** A hardware-based, always-on form of indirect-branch restriction that
  mitigates Spectre v2 with far less overhead than software retpoline.
- **Newer microarchitectures.** Each generation has closed further variants (Foreshadow, MDS,
  etc.) in hardware, so the set of attacks a CPU is exposed to shrinks over time — visible in the
  checker output, where most later CVEs report "not affected".

### Overall

The experiment is a concrete illustration of the current state of these vulnerabilities:
**Meltdown has been effectively solved in hardware** and needs no software mitigation on modern
CPUs, whereas **Spectre is more intrinsic to speculative execution** and still depends on a
combination of compiler techniques, kernel mitigations, microcode, and application-level defenses
that trade some performance for safety.

---

## References

1. speed47, *spectre-meltdown-checker*. https://github.com/speed47/spectre-meltdown-checker
2. IAIK, *meltdown* proof of concept. https://github.com/IAIK/meltdown
3. flxwu, *spectre-attack-demo*. https://github.com/flxwu/spectre-attack-demo
4. Lipp et al., *Meltdown: Reading Kernel Memory from User Space*, USENIX Security 2018.
5. Kocher et al., *Spectre Attacks: Exploiting Speculative Execution*, IEEE S&P 2019.
