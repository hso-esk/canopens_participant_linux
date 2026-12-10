# SPSEC Project

This project implements the Security Protocol for Securing Electronic Communications (SPsec) over CAN FD. It provides a secure channel over an untrusted CAN network, guaranteeing confidentiality, integrity, and authenticity for CAN FD frames via a proxy architecture.

## SPsec Overview
SPsec is designed as a **Small-Packet Network Security Sublayer**. It is primarily targeted at the lowest layer of the automation pyramid—connecting sensors and actuators to control units where traditional internet-style security (which might demand 256-bit overheads) is mathematically impossible due to extreme packet size limitations (e.g., standard CAN or CAN FD frames).

The SPsec architecture divides communication into distinct planes to cleanly isolate security operations from payload forwarding.

```mermaid
graph TD
    subgraph Host Application
        A[Unprotected Data Plane]
        B[Internal Control Plane<br>Alerts/Status]
    end

    subgraph SPsec Sublayer
        C{SPsec Core}
    end

    subgraph Physical Network CAN FD
        D[Protected Data Plane]
        E[External Control Plane<br>Sync, Heartbeat, Config]
    end

    A --> C
    C --> B
    C <--> D
    C <--> E
```

## Security Concepts
The protocol defines several roles, primarily the **Participant** (devices participating in secure communication) and the **Sync Role** (providing a counter or timestamp to guarantee uniqueness).

### Key Management Hierarchy
SPsec security operates on various pre-shared keys defined by strict priority and usage boundaries:
1. **Provisioning Key**: Optional device-specific key, usually installed by the manufacturer.
2. **Integrator Key**: Single network system key, installed when the network is first powered up.
3. **Seed Key**: Shared key base updated with every maintenance cycle.
4. **Session Key**: Short-lived key used during time-limited 1:1 sessions (mutual authentication).
5. **Communication Key**: Automatically derived from the Seed key (rolling keys) for secure grouping.

Security mechanisms include 1:1 sessions for mutual authentication (resembling cTLS/TLS-PSK), uniqueness values to prevent replay attacks, and a Secure Heartbeat for injection detection.

## Modular Repository Structure

- **[common/](./common/README.md)**: Shared utilities handling cryptographic primitives, key management, message formatting, and backend abstractions for wolfSSL and mbedTLS.
- **[platform/](./platform/README.md)**: Hardware/OS Abstraction Layer (HAL) providing unified access to underlying requirements like CAN interfaces, non-volatile storage, secure random number generation, and timers.
- **[spsec_can_protocol/](./spsec_can_protocol/README.md)**: Logic mapping the SPsec Sublayer Data and Control planes down to CAN FD frames, satisfying the low-overhead requirements of small-packet serial networks.
- **[spsec_participant/](./spsec_participant/README.md)**: The main SPSEC Participant application, implementing the SPsec roles and state machines (e.g. WAITING, SECURE) while orchestrating the separation of control and data planes.

## Python configurator (submodule)

The Python configurator (`canopens_configurator_python`, library `spsec_configurator`) provisions participants. It is the
submodule `canopens_configurator_python`; the participant build and its ctest do not need it. The end-to-end scripts
`tests/run_e2e*.sh`, the interactive GUI demo `tests/run_interactive_gui.sh`, the live capture `tests/wireshark_live_capture.sh`,
the live GUI and fault-injection suites in `tests/live/` and the tools `tests/send_message.py`/`.sh` find it through
`tests/configurator_env.sh`:

1. `SPSEC_CONFIGURATOR_SRC`: its `src/` directory, else
2. the submodule `canopens_configurator_python/src`, else
3. the sibling checkout `../canopens_configurator_python/src`.

Without any of them they stop with exit status 2 and a message that says so.

```bash
git submodule update --init canopens_configurator_python
bash canopens_configurator_python/setup_env.sh        # its .venv with requirements.txt
source canopens_configurator_python/.venv/bin/activate
```

## License

This project is licensed under the **BSD 3-Clause License**.
See [LICENSE](./LICENSE) for full license text.

---

## ⚠️ CRYPTO Backend & License Notice

This project supports two crypto backends. The **default is wolfSSL**.
Your obligations differ depending on which backend you use:

| Backend | Backend License | Your binary license |
|---|---|---|
| **wolfSSL** (default) | GPLv3 or Commercial | Must be **GPLv3** or requires paid commercial wolfSSL license |
| **mbedTLS** | Apache-2.0 | Remains **BSD 3-Clause** ✅ |

### Building with wolfSSL (default)

wolfSSL is included as an optional git submodule and is **not initialized by default**.
You must initialize it manually (about 1.1 GB with history; only this submodule, not `--recursive`):

```bash
git submodule update --init external/wolfssl
cmake -B build
cmake --build build -j
```

By building with wolfSSL, you accept the terms of its license:
- **Open source (GPLv3):** https://www.wolfssl.com/license/
- **Commercial license:** available at https://www.wolfssl.com/license/ ($7,500/SKU)

### Building with mbedTLS (BSD 3-Clause compatible)

```bash
git submodule update --init external/mbedtls
cmake -B build -DSPSEC_CRYPTO_BACKEND=mbedtls
cmake --build build -j
```

mbedTLS is licensed under Apache-2.0, which is fully compatible with BSD 3-Clause.
No additional license obligations apply.

---

## Salt length and ASCON-128

The pre-shared salt is fixed at 16 bytes (128 bit, SPsec302 v1.44 §2.5;
`common/include/keys.h` `SALT_LEN`); the former `-DSPSEC_SALT_LEN=8|12` option
is gone. AEAD nonces take the length the method requires: the 64-bit
timestamp (data plane) or 32-bit session counter (sessions), then the CAN ID
low 16 bits (data plane), then the lowest salt bytes (SPsec302 §1.4, §2.10,
§3.4). Storage written with an 8- or 12-byte salt is not readable any more;
such devices need a Manufacturer Reset (7Fh) and re-provisioning.

**ASCON-128 does *not* need a longer salt or any other build option** - it works
against the plain default build. The data-plane nonce length is derived
per-algorithm at runtime via `crypto_get_nonce_len(algorithm)` (12 bytes for
AES-GCM/ChaCha20-Poly1305, 16 for ASCON-128), not from a build-time knob.

Select the algorithm at runtime with `spsec_participant --ascon` or `--chacha` (default AES-GCM); the configurator (`canopens_configurator_python/spsec_cli.py`) needs the same flag for a given session, since AEAD tags are algorithm-specific.

ASCON-128 is only implemented in the wolfSSL backend — a `--ascon` run needs the configurator built with wolfSSL too, even if the participant already defaults to it (`tests/run_e2e_matrix.sh` covers ASCON and both crypto backends).

---

> **Note:** This project (its source code) is licensed under BSD 3-Clause regardless
> of which crypto backend you choose. The license obligations described above apply to
> **compiled binaries** that you distribute, not to this repository itself.

## FLM virtual device (`scripts/flm_virtual_device.sh`)

The participant with FLM and the `lpc55s16` layout on virtual CAN is the virtual SPsec device the `learn` command of flm-backend-hawkbit and
flm-backend-mender shows by default. `scripts/flm_virtual_device.sh start --psk-file F --kek-file F` builds it (cmake, `out/flm-virtual-device/build`), starts
it as PID 121 on vcan5 (secure bus) / vcan6, provisions it with the Python configurator (`tests/configurator_env.sh`: the submodule `canopens_configurator_python`,
`SPSEC_CONFIGURATOR_SRC` or a sibling checkout; bus keys `tests/example_keys.txt` or `SPSEC_KEYS_FILE`) and waits until it answers. It stays attached to the
terminal and shows the log live; Ctrl+C or closing the terminal stops the device; a device already running is attached to, not
started again. The terminal shows the events (FLM staging, reset, swap, trial, confirm, receipt; warnings, errors); `--full` every
line. `logs --events` (with `-f`: follow) shows the same from another terminal. `start --detach` runs it in the background instead
(until `stop`). Also `status` (installed version: running, read over the bus, read-only; stopped, the version of its storage as read at
its last stop or run, 0 after `reset`),
`logs`, `stop` (the version stays), `reset` (stop and delete the storage). Options `--pid`, `--if`, `--insecure-if`, `--dir`. It never runs sudo (it prints
the vcan command) and refuses when another participant with the same PID listens on the same interface. Test: ctest `flm_virtual_device_args`.

## Code updates with FLM: memory layout (`SPSEC_WITH_FLM=ON`)

FLM comes from the submodule `external/flm-core`, which is not public yet. `.gitmodules` marks it
`update = none`: clones skip it, also with `--recurse-submodules`, and the default build has no FLM. With access to its
repository, `cmake -DSPSEC_WITH_FLM=ON` fetches it by itself when it is missing (`git submodule update --init --checkout external/flm-core`),
or `-DFLM_CODE_DIR=<flm-core tree>` names another checkout.

The participant stages D2h code updates with FLM-Update and installs them with FLM-Boot at power-up (key and flash settings:
`platform/flm_port.c`). The flash is a file (`<storage>/flm_flash.bin`, or `SPSEC_FLM_FLASH_FILE`) and has one of two memory layouts:

| Layout | What | For |
|---|---|---|
| `host` (default) | flm-core's test layout: 256 KiB NOR file, 4 KiB sectors, component 0 (64 KiB) and 1 (16 KiB), copy mode, fallback image | FLM's own tests, small test payloads |
| `lpc55s16` | the LPC55S16 board's layout (swap mode, 512-byte pages programmed once per erase, state, plan and manifest pages): images up to 99,328 bytes, one component | the board's firmware images (for example `spsec_lpc55s16_p121.bin`, 84,360 bytes), updated by the same FLM process as the board |

Choose it with the CMake option `-DSPSEC_FLM_LAYOUT=host|lpc55s16` (default of the build) or at run time with the environment variable
`SPSEC_FLM_LAYOUT` (wins over the build). With `lpc55s16` the install is a swap, as on the board: FLM-Boot (run at power-up in this process)
swaps the staged image into slot A and starts it on trial; the participant confirms it after `SPSEC_FLM_SELFTEST_S` seconds (default 10)
of its main loop, and FLM-Boot swaps the old image back when it is started `FLM_TRIAL_BOOTS` (3) times without confirmation. There is
no image to run on Linux: the update is a file in the flash file (the log line "FLM swap: running slot A, on trial ..."). The start log
line names the layout: `FLM enabled: flash <file> (layout lpc55s16, swap mode, 512-byte pages), ...`.

**Storage note.** A flash file belongs to the layout it was written with. A file of another size (the host file is 262,144 bytes, the
lpc55s16 file 231,424 bytes) is refused at start with a message and left untouched; remove it (this erases the installed-version state)
or set `SPSEC_FLM_LAYOUT` back. A fresh storage directory works with either layout. The numbers of `lpc55s16`
(`platform/flm_layout_lpc55s16.h`) are a copy of the board's `lpc_flm_layout.h`; the ctest `flm_layout_drift` compares them when the board
checkout is next to this one (`-DSPSEC_LPC55S16_REPO=<dir>`, default `../spsec-participant-lpc55s16`) and is skipped otherwise.
Tests: `flm_layout_lpc55s16` (84,360 byte install with trial and confirm, revert, the largest image 99,328 bytes, 99,329 bytes refused,
storage of the other layout refused). The end-to-end run with the real image is outside this repository.

## Quickstart

1. **Clone** the repository and initialise only the submodules the build needs, one by one (never `--recursive`: that
   pulls wolfSSL, about 1.1 GB, and nested submodules nothing here uses):
   ```bash
   git submodule update --init common platform spsec_participant spsec_can_protocol external/mbedtls
   git submodule update --init --checkout external/flm-core   # only for -DSPSEC_WITH_FLM=ON (code updates), see below
   git submodule update --init external/wolfssl        # optional: the wolfSSL backend (default) and ASCON-128
   ```
2. **Provision CAN interfaces.** For virtual testing run `sudo ./setup_vcan.sh`: it creates `vcan0` to `vcan10` (MTU 72);
   `sudo ./setup_vcan.sh 3` creates only `vcan0` to `vcan3`. Below, `vcan0` is the secure bus and `vcan1` to `vcan3` the
   insecure sides. For hardware, configure your `canX` devices with matching bit rates (2 Mbps data by default).
3. **Build** (mbedTLS backend; the default backend wolfSSL needs `external/wolfssl`, see the licence notice above):
   ```bash
   cmake -B build -DSPSEC_CRYPTO_BACKEND=mbedtls
   cmake --build build -j
   ```
4. **Run** two participants and the Sync role (one terminal each, or with `> pNNN.log 2>&1 &`):
   ```bash
   ./build/spsec_participant -s vcan0 -i vcan3 -t -p 120 -l DEBUG
   ./build/spsec_participant -s vcan0 -i vcan1 -p 123 -l DEBUG
   ./build/spsec_participant -s vcan0 -i vcan2 -p 124 -l DEBUG
   ```
   They start in the `WAITING` state: without keys nothing is exchanged yet.
5. **Provision** every participant with the Python configurator (the submodule, see "Python configurator" above) and the
   public example keys:
   ```bash
   for pid in 120 123 124; do
       python3 canopens_configurator_python/spsec_cli.py -i vcan0 -p "$pid" -k tests/example_keys.txt
   done
   ```
   Each participant logs `set SECURE state` once it has its keys and the time of the Sync role. Keys and configuration are
   stored, so a restarted participant comes back SECURE.

   Without a configurator, for a quick test only, a participant can read its keys from a file at start: add
   `-k tests/example_keys.txt` to each line of step 4.
   > The bundled `tests/example_keys.txt` holds **public test vectors** only — never ship real keys in-tree.

6. **Test** To send data from vcan1 to vcan2 over participants run (the packages in a virtual environment):
   ```bash
   python3 -m venv .venv && . .venv/bin/activate
   pip install -r tests/requirements.txt
   python ./tests/receive_can_data.py
   python ./tests/send_can_data.py
   ```

## CLI Summary

| Flag                         | Description                                                      | Default  |
| ---------------------------- | ---------------------------------------------------------------- | -------- |
| `-s`, `--secure-if <name>`   | Secure CAN FD interface.                                         | `vcan0`  |
| `-i`, `--insecure-if <name>` | Insecure CAN FD interface.                                       | `vcan1`  |
| `-l`, `--log-level <level>`  | Log verbosity (`DEBUG`, `INFO`, `WARNING`, `ERROR`, `CRITICAL`). | `INFO`   |
| `-p`, `--id <1-127>`         | Participant identifier (7-bit).                                  | `123`    |
| `-k`, `--keys_file <path>`   | Key dictionary file (required for secure sessions).              | _unset_  |
| `-t`, `--timesync`           | Enable time authority role.                                      | Disabled |


## Send your own messages

`tests/send_message.py` (wrapper `tests/send_message.sh`, which also finds the configurator) sends your own messages through
a network that is **already set up**: it puts plain CAN FD frames into the insecure side of participant A (`-i`, default
`vcan1`), A protects them with SPsec and puts them on the secure bus (`-s`, `vcan0`), the peer participant B decrypts them
and outputs them on ITS insecure side, where the script prints what arrives (decoded id and data, latency). It is the same
idea as the LPC serial bridge, with a CAN interface instead of a serial line.

```bash
# on a network set up as in the Quickstart (A: -i vcan1, B: -i vcan2, Sync role -t, all provisioned and SECURE)
tests/send_message.sh --id 0x123 --data DEADBEEF --listen-if vcan2
tests/send_message.sh --id 0x181 --text hello --count 10 --rate 5 --listen-if vcan2 --secure-if vcan0 --show-wire
tests/send_message.sh --interactive --listen-if vcan2        # lines: 'ID HEX', 'ID text:hello', or only 'HEX' (last ID)
tests/send_message.sh --echo --listen-if vcan2               # on the peer: every frame comes back
tests/send_message.sh --id 0x123 --data 01 --listen-if vcan1 # ... round trip A -> B -> echo -> B -> A
```

| Option | Meaning |
| ------ | ------- |
| `--insecure-if IF` (`vcan1`) | insecure side of A: the frames go in here |
| `--secure-if IF` (`vcan0`) | the secure bus (preflight; `--show-wire`) |
| `--id ID` (`0x123`), `--extended` | 11-bit identifier; 29-bit only with `--extended`, not in the control plane ranges (top byte 02h, 06h, 0Ah, 12h, 1Ah, 1Eh) |
| `--data HEX` / `--text STRING` | payload, 0 to 48 bytes (`SPSEC_DATA_PLANE_MAX_PAYLOAD`; more is refused with exit status 1) |
| `--count N`, `--rate HZ` | repeat the frame (20 frames/s; 0 = as fast as possible) |
| `--listen-if IF`, `--listen SECS` | insecure side of B: what arrives there is printed with its latency; wait up to SECS (2) for the last frame |
| `--show-wire` | also the frames of the sent ids on the secure bus: ciphertext, padding, 2 byte stamp, 8 byte tag; flags plaintext (authentication-only mode) |
| `--echo` (`--echo-id ID`) | peer mode: receive on `--listen-if` and send every data frame back into the same interface |
| `--interactive` | read frames from stdin until `quit` |
| `--out FILE`, `--all` | write `<id hex> <data hex> <latency ms>` per arrived frame; print the other frames of `--listen-if` too |

The participant bridges **CAN FD frames only** (a classic CAN frame is dropped), so the script sends every frame as CAN FD with
BRS, also those of 8 bytes or less; B outputs the same identifier and data. The repository has no echo application of its own: `--echo`
is that application.

**The script never provisions, flashes or changes keys.** Its preflight is read-only: the interfaces exist, are up and have
MTU 72; the participants run on the given interfaces (process table: `spsec_participant` with the matching `-s`/`-i`) and a Sync
role (`-t`) runs on the secure side; each participant is Secure, read from its log (the last `State transition`; the participant
logs it at every log level, so `> file 2>&1` as in the end-to-end test is enough; a participant that logs to a terminal shows
"state unknown" and the check relies on the transfer). If the network is not set up it prints what is wrong and the exact commands
that set it up (the participant start lines of the end-to-end test and the configurator `spsec_cli.py`) and exits with status 2.
Exit status: 0 ok, 1 usage error, 2 not set up, 3 frames did not arrive. Options that go beyond the read-only check, all off by default:

- `--wait-secure SECS`: wait for the participants to reach Secure (a freshly provisioned follower needs about 5 s).
- `--probe`: also ask each participant through the configurator library (`SPSEC_CONFIGURATOR_SRC`; session with the integrator
  key of `--keys`, default `tests/example_keys.txt`; reads D0h, writes nothing). A session leaves Secure for about 5 s; the script waits.
- `--setup`: runs exactly the printed commands on an empty network (starts Sync role 120 on `--setup-sync-if`, 121 on
  `--insecure-if`, 122 on `--listen-if`, provisions them with the example keys, waits for Secure, then sends), logs in `--setup-dir`;
  the participants stay running.

Test: `tests/run_e2e_send_message.sh` starts the three participants on `vcan0`-`vcan3` (override `SM_SECURE_IF`, `SM_A_IF`, `SM_B_IF`,
`SM_SYNC_IF`; `vcan4`, `SM_FREE_IF`, is only listened on; it refuses to start when a participant already uses them: the other end-to-end tests use the same interfaces), provisions them with
the configurator (the test's own setup), sends text, 48 byte, empty, 29-bit and burst messages in both directions, checks the arrival and the
ciphertext, the echo round trip, the interactive mode and `--probe`, the negative cases (no participants, not provisioned, payload too
long, identifier out of range, interface missing, nothing arrives) and `--setup` on an empty network.
