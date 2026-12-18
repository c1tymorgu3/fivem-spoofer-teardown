# Inside a FiveM spoofer: the signed Intel driver in its backpack

*Lab diary, December 2026*

This isn't a vendor report. It's the story of how a sample that markets itself as a "FiveM / RedM Spoofer" was opened up in an isolated lab, in the order things actually happened.

One housekeeping note first: the original filename looks like it gets minted per customer, so it's redacted below and only hashes are given. There is no working exploit or crack code published here. This is a map of what the binary does.

## The file

| What | Value |
|---|---|
| Filename | `<redacted>` |
| Size | 24,773,120 bytes |
| SHA-256 | `ddc63cda0c9b671219f925b9e4a3b6d610470229b89b8db6251baefdc6abe00e` |
| MD5 | `dca725ec7981ec4cbc089316e8f4fd78` |
| Format | x64 PE, GUI, `requireAdministrator` |
| Packer | Oreans WinLicense 3.x (Themida / SecureEngine family) |
| Host AV label | `Trojan:Win32/Vigorf.A` (ThreatID 2147735505) |

Sections are the usual WinLicense arrangement: `.text`, `.rdata`, `.data` and `.pdata` all sit there high-entropy and encrypted; `.xdata` has zero raw size but is RWX and receives the unpacked loader; `.sdata` holds an aPLib-style stub plus compressed data; `.arch` is more high-entropy filler. Entry point is `0x142C62058` in `.sdata`.

## Opening the box

Step one was getting the loader to run somewhere we could watch it. We used a small Unicorn-based user-mode emulator with the real system DLLs mapped in and API calls stubbed at their exports.

- The entry stub call/pops to the `.xdata` base and decompresses four aPLib chunks there.
- The WinLicense loader then does the rounds: PEB walking, manual resolver for API sets and forwarded exports, vectored exception handlers, a worker thread for timing checks, `NtQueryInformationProcess` and `FindWindowA` pokes, the `DbgUiRemoteBreakin` patch, registry peeks at `HARDWARE\ACPI\DSDT\VBOX__`, and a pile of `vmaware`-style checks built around CPUID, firmware tables and thread timing.
- Then it decrypts `.text`, `.rdata`, `.data`, `.pdata` and `.rsrc` in place with `VirtualProtect` dances and jumps to the real code.

The CRT underneath was still recognisable: `__security_init_cookie` at `0x1402773B0`, `__scrt_common_main_seh` around `0x140276870`, and **`WinMain` at `0x140069160`**. But the first instructions of WinMain jump straight back into `.xdata` — the application's main body is virtualised by the WinLicense VM.

We let it run until the login screen drew, took a full memory image from that state (56.5 MB, image base `0x140000000`), and did the static work against that. That dump is the "decrypted binary" for everything below.

## What the app ends up being

Once decrypted, the strings are chatty.

- Product keys: `fivem`, `fivem_private`, `fivem2`, `fivem3`, `fivem_spoofer`, `redm_spoofer`, `re_driver`, `robrun`.
- UI: Dear ImGui on D3D11, Noto Sans. Login screen, cheat list, news screen, and a **Spoofer Settings** panel with `Spoof MAC Address`, `Respoof Serials` and `Unlink Account`.
- Error strings `Error while spoofing #6!` through `#21`, and a long `injection.error.*` family (`process_not_found`, `open_process`, `write_module`, `hide_handles`, …).
- An "Auto-Reinject" tooltip that explains it keeps the product loaded across game restarts and re-injects when the game is back.
- RTTI for the packet types the backend is expected to send: `HelloWorldPacketData`, `AuthenticationPacketData`, `AuthenticationResponsePacketData`, `ChallengeRequestData/Response`, `ServerIdentitySigPacketData`, `MenuData`, `SubscriptionData`, `Injection*PacketData`, `RouteRedirectPacketData`, `AutoReinjectStatePacketData` and so on.

So it's two products sharing one binary: a HWID spoofer with a familiar settings panel, and a RedCore client for subscription auth and code delivery.

## The RedCore wire

This was the fun part. The client opens plain TCP (`51.75.170.122:10001`) and speaks its own framing — no TLS in sight.

```
u32 BE  length of body
body:
  3 bytes   flags           (00 00 00 plaintext; first flag = encrypted marker)
  u32 LE    CRC32(envelope) (standard zlib/IEEE CRC-32, routine 0x1400fd0f0)
  u32 LE    len(envelope)
  envelope:
    u32 LE  typeId
    u32 LE  payload_len
    payload
```

Many payloads contain a second 11-byte frame of the same shape (`[000000][crc32][size][fields]`), produced by that event's serializer.

**Type IDs are just a Jenkins hash.** `typeId = Jenkins one-at-a-time(event name)`, computed at `0x140140ed0`. The full list of 21 known events is in [`evidence/redcore_typeids.txt`](evidence/redcore_typeids.txt). A few examples: `onHelloWorld 0xC82464CD`, `onExchangePublicKey 0x35B08E9D`, `onPeerToPeerExchangeReady 0x25509695`, `onProtocolVersionAck 0xFCFD96AA`, `onHelloWorld`, `onAuthenticationRequest 0x8ADDC19F`, `onAuthenticationResponse 0x5BCFA69E`, `onExecuteInjection 0x245236D6`.

**Crypto.** P-256 ECDH through Chilkat's `CkEcc`. The server sends its public key as `Base64(0x04 || X || Y)`; the client replies with `Base64(DER SubjectPublicKeyInfo)`. The raw X coordinate of the shared secret becomes a 32-byte AES key. Transport is **AES-256-CBC, PKCS#7, IV = `00 01 02 … 0F`** — fixed, shared by both directions. Later keys are derived with HKDF-SHA256 from labels `redcore-v2-c2s` and `redcore-v2-s2c`; they look aimed at GCM handles, but everything we saw stays on the CBC path.

**The handshake, in order:**

1. Server → `ExchangePublicKey` (plaintext). Client stores it, bumps its connection state, replies with its own key (158 bytes).
2. Server → `PeerToPeerExchangeReady` (plaintext). Both sides derive the secret; everything after this is encrypted. Client sends `HelloWorld` (64 hex chars) and `ProtocolVersionRequest`.
3. Server → encrypted `ProtocolVersionAck` (`01`).
4. Client → encrypted `AuthenticationRequest`. Its plaintext is a JSON-ish blob of machine identifiers (`BASEBOARD`, `CPU`, `GPU`, `RAM`, `SYSINFO`, `SYSSLOT`) plus `vmDetected`, `vmHardened`, `vmScore`, `vmBrand`. The client does its own VM fingerprinting and reports the result to the server.
5. Server → encrypted `AuthenticationResponse` containing `SubscriptionData` and a list of `MenuData` entries (id + display name). On a good parse the client jumps to `0x140988019`, sets state to authenticated, copies menu items into the ImGui list and starts drawing the cheat screen at `0x140152b10`.

## The first crack: a fake server

We wrote our own RedCore server that does the whole thing with real crypto: P-256 ECDH, AES-CBC, HKDF, the handshake above, then a deterministic 376-byte stream with one subscription and two menu entries ("RE Driver", "Item Two"). Feeding it to the emulated client through the `recv` shim produced the first genuine "it works" moment of the project:

- the client sent 158 / 30 / 112 / 160-byte frames — its public key, P2P ready, encrypted HelloWorld, encrypted auth request;
- it accepted our encrypted `AuthenticationResponse`;
- `0x140988019` (auth success) fired;
- `0x140154a90` copied the menu entries into the cheat list;
- `0x140152b10` rendered the authenticated screen seven times before we stopped the run.

The trace is in [`evidence/emu_verify_excerpt.txt`](evidence/emu_verify_excerpt.txt). No account, no real server, no real cheat payload — just the client talking to us.

**The local gates.** Before that we had to get past the client's own "are you allowed in?" checks. They are, unsurprisingly, local state: a connection-state setter that wants `6`, a permission check that gates each menu entry, and a readiness helper that returns a string. We found the spots and flipped them in the emulator, and the gate fell open. We're deliberately not printing the addresses or patch bytes here — it's the only dynamic part of the whole thing, and it is exactly the line between "understood it" and "handed out a cracked build".

## The driver in its backpack

Buried in the decrypted `.rdata` at RVA `0x1927dc0` (VA `0x141927dc0`) sits a complete driver blob, `0x8708` bytes. It is byte-identical to the publicly known Intel Network Adapter Diagnostic Driver:

- Original name `iQVW64.SYS`, FileVersion **1.03.0.7**, built 2013-11-14, PDB `iqvw64e.pdb`.
- Authenticode: **Intel Corporation / LAN Access Division**, VeriSign Class 3 Code Signing 2010 CA, Symantec timestamp `2013-11-14 15:23:22 UTC`. Signature valid — that's the point of using it.
- `DriverEntry` creates `\Device\Nal` with `\DosDevices\Nal` symlink, DeviceType `0x8086`.
- The control handler accepts four **`METHOD_NEITHER`** IOCTLs:

| IOCTL | Handler | FunctionId range | What it is |
|---|---|---|---|
| `0x80862007` | `sub_113C0` | 1..59 (35 implemented) | port I/O, arbitrary read/write, memmove/memset, MmMapIoSpace/MmUnmapIoSpace, MmGetPhysicalAddress, MDL allocations, DbgPrint |
| `0x8086200B` | `sub_11A60` | 1..7 | PCI config space |
| `0x8086200F` | `sub_11330` | 1..3 | interrupt flag / status |
| `0x80862013` | `sub_13FA0` | – | NAL OS-specific |

`Type3InputBuffer` is never probed and lengths are trusted. That's CVE-2015-2291. No MSR access in the handler set, but arbitrary read/write makes that moot.

**How the spoofer uses it.** A loader at `0x140ac7d40` mints a random 10–29 letter service name, drops the driver on disk, enables `SeLoadDriverPrivilege` (`RtlAdjustPrivilege` wrapper at `0x140ac6ca0`), writes `HKLM\SYSTEM\CurrentControlSet\Services\<random>` with `ImagePath`/`Type`, and calls `NtLoadDriver` (`0x140acdc10`). Then it opens `\\.\Nal` and runs a few init routines.

The app only ever sends IOCTL `0x80862007`, via five wrappers: FID `0x33` (memmove — kernel read/write), `0x30` (memset), `0x25` (`MmGetPhysicalAddress`), `0x19` (`MmMapIoSpace`) and `0x1A` (`MmUnmapIoSpace`). On top of those sit `0x140ac8960` (read), `0x140ac89a0` (write) and `0x140ac89e0` (phys → map → copy → unmap). With that primitive the app scans `ntoskrnl.exe`, `ci.dll` and `WdFilter.sys` for exports and byte patterns, verifies existing hooks, installs **12-byte inline hooks** (`48 B8 <imm64> FF E0`) through a jump table at `0x1409f5400` with about a dozen hook routines, and sweeps handle tables with `NtQuerySystemInformation(0x40)`.

So the driver is not a "change my MAC" gimmick. It is a kernel read/write bootstrap used for patching the kernel and staying out of sight; the HWID edits sit on top of that. The full FunctionId table and annotated call map are in [`evidence/driver_ioctls.txt`](evidence/driver_ioctls.txt).

## Injection: the front door, not the room

The client carries packet types and handlers for delivering code into a game process. We mapped them from RTTI through field codecs to the event table.

**Registered incoming handlers (four):**

| Event | typeId | Handler |
|---|---|---|
| `onInjectionQueuePosition` | `0xE12BA6D6` | `0x140997050` |
| `onResolveImportRequestCL` | `0x626A9299` | `0x140996b00` (VM) |
| `onExecuteInjection` | `0x245236D6` | `0x140996d90` (VM) |
| `onRedirectPacketData` | `0xA5D78C73` | `0x140999dc0` (VM) |

Three more handlers exist in vtables but are **not registered** in the client's incoming dispatcher: `onInjectionRequest` (`0xFE0F341D`), `onAutoReinjectState` (`0x47236575`) and `onResolveImportRequestSV` (`0xB4EE02A3`). Sending any of those makes the worker close the socket and exit; they look like client→server events.

For all eight `Injection*` data structures we wrote serializers and fed them through the fake server:

- `onInjectionQueuePosition`, `onResolveImportRequestCL` and `onExecuteInjection` dispatch cleanly through handler → trait → codec and the connection survives.
- `onExecuteInjection` accepts a benign `InjectionLoadPacketData` (0xA8 bytes). With the byte at `+0x78` set to zero it copies the packet into a heap object and returns true; non-zero sends it down another branch that reads `+0x7C` and returns false. It parsed a fake MZ blob and kept it around.

We stopped at the packet-handling layer. Actually getting a module written into a running game process is a step we didn't take in this pass.

## The native run

Running the rebuilt binary natively inside a VMware guest is where we stopped for now.

1. **First dialog.** The recovered image starts fine through the Windows loader, then Themida pops a `#32770` window titled `Themida`: *"Sorry, this application cannot run under a Virtual Machine"* and exits on OK.
2. **Hiding the obvious.** We set `hypervisor.cpuid.v0=FALSE`, `smbios.reflectHost=TRUE`, board/serial reflect, a static non-VMware MAC; stopped and removed VMware Tools services; and renamed registry display-adapter strings from "VMware SVGA 3D" to "Intel(R) UHD Graphics 630".
3. **The dialog changes.** The anti-VM message disappears — and so does the app. A different box shows *"An internal exception occurred (Address: 0x4277ecd3)"*. The real address is `0x14277ecd3`, inside `.xdata`, in a WinLicense VM handler (`rep movsb`). Another run reports `0x422cc0ad` (real `0x1422cc0ad`).
4. **Watching with Frida.** In the guest, a Frida trace shows the anti-VM logic going native: `NtOpenKeyEx`/`NtQueryValueKey` on `DriverDesc`, `SystemBiosVersion`, `VideoBiosVersion`, `VBOX__`; `GetSystemFirmwareTable("RSMB")`; `NtQuerySystemInformation(11)` walking loaded kernel modules for VMware drivers; sandbox probes for `dateinj01.dll`, `cmdvrt32.dll`, `SbieDll.dll`; and the VMware backdoor via `in eax, dx`.
5. **Hooking the checks.** A suspended-process launcher hooks `kernel32`/`kernelbase!GetSystemFirmwareTable`, `EnumSystemFirmwareTables` and `ntdll!NtQuerySystemInformation(11)` in the child, feeding clean SMBIOS and module lists. The hooks demonstrably fire and the loader does decrypt its sections; the internal exception still lands before OEP or `WinMain` ever execute.

So: native, license-free execution on Windows has **not** been achieved yet. The only post-auth screen we have is the one the emulated client drew against our fake server.

## What's still open

- Get the native image past the loader to `WinMain` inside the VM (or on a machine that isn't a VM). That's the missing step for a standalone Windows build.
- The write-into-process step of `onExecuteInjection` wasn't explored in this pass.
- The `onServerIdentitySigned` / challenge flow wasn't needed to reach auth success in the emulator and wasn't tested end to end.
- Windows 11 was not tried; the lab box was Windows 10 19045.
- The driver's HWID-changing behaviour was mapped in the binary but not run end-to-end on a clean machine.

## Evidence map

Raw, unexplained bits live under `evidence/`:

| File | What's in it |
|---|---|
| `hashes.txt` | SHA-256 / MD5 / sizes |
| `iocs.txt` | strings, paths, network and registry indicators |
| `redcore_typeids.txt` | event → typeId table |
| `driver_ioctls.txt` | IOCTL / handler / FunctionId summary and app-side anchors |
| `themida_dialogs.txt` | the two Themida messages as window text |
| `emu_verify_excerpt.txt` | trace lines from the fake-server run |
| `screenshots/themida_internal_exception.png` | the internal-exception box |

`SHA256SUMS.txt` covers everything in this folder.

## Scope note

This was done with an isolated VM and our own fake server; nothing touched the real backend and no account was used. It's published for people who need to recognise this family of tooling. The driver alone is reason enough to treat anything bundling it as hostile: it hands kernel read/write to user mode, signed by a company that isn't this one. Don't use any of this to get around licensing, anti-cheat or the law.
