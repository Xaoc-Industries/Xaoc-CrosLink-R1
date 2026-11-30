# CrosLink

**Post-quantum mesh overlay network for connecting sites, devices, and cloud workloads over untrusted networks.**

CrosLink (Release 1: `QNyx 1.0.0`, `QCtrl 1.0.0`, `QCore 1.0.0`) is built in Rust using a pure-Rust cryptographic and TLS stack (`qtls` / `rustls` + RustCrypto). It secures both peer-to-peer data-plane tunnels and end-to-end encrypted management channels with NIST post-quantum algorithms.

---

## Architecture

CrosLink is composed of three core components:

| Component | Platform | Role |
| :--- | :--- | :--- |
| **`QNyx`** | Linux hosts, Android | Mesh agent that builds mutually authenticated, encrypted tunnels to peers, enforces controller-signed configurations, and reports status. Doubles as a self-extracting installer when packaged by `QCore`. |
| **`QCtrl`** | Hosted service (Xaoc Industries) | Control-plane relay that authenticates endpoints, pairs agents with consoles via two-party mailboxes (*boards*), and routes end-to-end encrypted messages without access to plaintext or private keys. |
| **`QCore`** | macOS, Windows, Linux | Operator desktop console that holds the controller identity key, generates pre-bound per-device installers, defines mesh topology, and signs configurations and commands. |

---

## Cryptographic Primitives & Protocol Stack

CrosLink implements NIST post-quantum algorithms across its transport, control, and data planes *(note: algorithm selection is not a claim of CNSA 2.0 compliance or FIPS 140-3 validation)*:

* **Key Establishment:** `ML-KEM-1024` (FIPS 203) for tunnel handshakes, in-tunnel rekeys, board-channel handshakes, and TLS 1.3 key exchange to `QCtrl`.
* **Digital Signatures:** `ML-DSA-87` (FIPS 204, pure mode with domain-separation context strings) for agent/controller identities, tunnel authentication, board handshakes, signed command envelopes, and the private `QCtrl` CA/server certificates.
* **Authenticated Encryption:** `AES-256-GCM` for tunnel traffic, board messages, handshake payloads, and TLS 1.3 records (`TLS_AES_256_GCM_SHA384`).
* **Hashing & KDF:** `SHA-512`, `HMAC-SHA-512`, and `SHAKE256` for transcript hashing, key derivation, and key identifiers; `SHA-256` / `HMAC-SHA-256` for operator key fingerprints and board IDs.
* **CSPRNG:** OS RNG for keys, salts, and handshake nonces; per-state `ChaCha20` CSPRNG seeded from the OS RNG for randomized tunnel frame nonces and cover traffic.

---

## Key Security Features

* **Pure Post-Quantum Control Transport:** `QNyx` and `QCore` connect to `QCtrl` over TLS 1.3 using pure `ML-KEM-1024` key exchange and an `ML-DSA-87` certificate chain pinned to a private CA. Non-PQ browser connections on the same port are restricted strictly to sign-up routes.
* **Zero-TOFU Installer Binding:** `QCore` generates single-file device installers embedded with the controller's `ML-DSA-87` public key and a 256-bit enrollment secret unseen by `QCtrl`. Devices verify the controller from first contact, and `QCore` binds the agent only after verifying its cryptographic enrollment proof—eliminating Trust-on-First-Use (TOFU) interception.
* **End-to-End Encrypted Management:** `QCtrl` acts strictly as an untrusted message relay. Commands and configurations are signed by the controller key, bound to the target agent's key, and protected by strictly increasing sequence numbers.
* **Hardened UDP Data Plane:**
  * Separate `AES-256-GCM` keys per direction with a 16,384-packet sliding replay window and coarse 100-second Unix-time AAD binding.
  * Automated in-tunnel `ML-KEM-1024` rekeying triggered at **300s** or **$2^{23}$ frames**, with hard fail-closed expiry at **450s** or **$2^{24}$ frames** and a **30s** receive-side liveness watchdog.
  * Optional fixed-size packet padding and Poisson-distributed cover traffic (`900–9,000` datagrams/sec) to obscure packet sizes and timing.
* **Remote Shell Off by Default:** Agents execute controller shell commands (`/bin/sh -c`) only if `/etc/qnyx/exec` exists as a regular file owned by the daemon's user, not group/world-writable, and containing the exact single byte `1` (`0x31`).
* **Fleet-Wide Controller Rotation:** Operators can rotate the controller `ML-DSA-87` key without reinstalling agents via a dual-signed rotation command countersigned by the new key.

---

## Deployment & Usage Overview

### 1. Sign-Up & Console Setup
Register a work email address through the `QCtrl` sign-up portal to receive a customer API key, then configure `QCore` on a managed workstation.

### 2. Building & Installing an Agent
In `QCore`, generate a per-device installer (`QNyx` binary + signed enrollment payload) and transfer it securely to the target Linux host:

```bash
# Install and start the QNyx systemd service (remote shell disabled by default)
sudo ./qnyx-installer

# Install with remote shell execution enabled (/etc/qnyx/exec = 0x31)
sudo ./qnyx-installer --exec

# Inspect embedded device name, controller fingerprint, and QCtrl CA fingerprint
./qnyx-installer --show

# Uninstall agent and remove /etc/qnyx
sudo ./qnyx-installer --uninstall
```

> **Security Note:** Installer binaries contain your customer API key and device-specific enrollment secrets. Copy the installer only to the intended host and delete it immediately after installation.

---

## Documentation

For complete protocol specifications, handshake diagrams, cryptographic label registries, threat models, and test evidence, see the **CrosLink Security Architecture White Paper** (`XI-CL-PUB-001`, v1.0).

---

## License

This software is licensed under the **PolyForm Strict License 1.0.0**. See the [LICENSE](LICENSE) file for full terms and conditions.

Copyright © 2026 Xaoc Industries Inc.
