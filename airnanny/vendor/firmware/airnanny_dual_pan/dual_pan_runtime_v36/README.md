# V36: explicit application status requests

Based on V35 for the amplified Holyiot nRF52840 dongle. Adds the separate
47-byte `STATUS_REQUEST` command while preserving the 68-byte `TYPE07_FAN`
contract and all existing context/readiness/counter guards. Capability:
`application_tx=typed_type07_repeat_late_join_query`.

Application-only image: `releases/airnanny_dual_pan_runtime_v36.hex`.
SHA-256: `F3FE4278DA06B24194944F263BCD9E677193265681C9A8F32B6C7C9AE63C4058`.
Built with the lineage GCC 7-2018-q2-update toolchain; text 65348, data 216,
bss 53236. Preserve the existing MBR and bootloader. No hardware flashing or
RF validation has been performed for V36.

The radio driver, admission filters, immediate ACK path, scheduler and recovery
behavior are byte-identical to V35. Only `include/management.h`,
`src/rejoin_transport.c` and `src/main.c` differ in the firmware inputs. The
native suite enforces that exact delta and adds query envelope, fresh-counter,
peer-isolation and legacy-command checks.

Host behavior, template provenance, limitations and installation are described
in `host/airnanny2mqtt/docs/INDEPENDENT_CONTROL_V36.md` from the repository root.
Offline end-to-end tests run the actual C dispatcher with disposable keys and
stores; these do not establish physical device compatibility.
