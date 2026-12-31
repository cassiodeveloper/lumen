# LUMEN firmware

*[Leia em português](README.pt-BR.md)*

A plug and play DNS filter for families, focused on blocking pornography.
It runs entirely on a **Waveshare ESP32-S3-ETH** (ESP32-S3R8, 16 MB flash,
8 MB octal PSRAM, W5500 Ethernet). No server of ours, no cloud.

License: GPL-3.0-or-later (see [`LICENSE`](../LICENSE)). To flash your board, follow the [docs](https://projetolumen.org/docs/flash/).

## What works

| Layer | How |
|---|---|
| Local list | 64-bit hashes (FNV-1a + splitmix finalizer) sorted in PSRAM, binary search. Matches the domain and every suffix (`cdn.x.site.com` matches `site.com`, `.xxx` matches the whole TLD). |
| Public lists | Downloaded by the device itself over HTTPS (ESP-IDF CA bundle): HaGeZi NSFW, OISD NSFW, StevenBlack porn-only and HaGeZi DoH/VPN/proxy bypass. Refreshed every 24 h (configurable). Duplicates across lists are removed, with a cap of 760 thousand hashes. HaGeZi comes from the author's GitLab, with his other official mirror (`hagezi-mirror.dnsbunker.org`) as the reserve. The current list is kept aside before downloading; if a list fails, the panel says so, the others are updated, everything that was already blocked stays blocked and LUMEN tries again after 1, 2, 4 h, up to 24 h. If old and new do not fit together, the previous list stays whole. |
| Offline first | The list is saved in a 6 MB flash partition with a CRC. At boot it already filters with the saved copy, before any network. |
| Filtered upstream | Cloudflare Families, CleanBrowsing Family/Adult or AdGuard Family, always over DoH with a verified certificate. Last resort: if every family resolver stays silent for more than 20 s, plain Cloudflare or Google DNS (also DoH) keeps the house online until one of them is back. The lists on the board, SafeSearch and the anti bypass stay on, and the panel and the light say so. With no list on the board, it does not resolve instead. Internet answers that point inside the local network are refused (DNS rebinding), also when the address is a hint in an HTTPS record or sits inside an IPv6 one. |
| Forced SafeSearch | Google (every ccTLD), YouTube (restrict), Bing (strict), DuckDuckGo (safe), answered with CNAME + A. |
| Anti bypass | NXDOMAIN for the Firefox DoH canary, iCloud Private Relay and known DoH resolvers, plus the HaGeZi DoH/VPN/proxy list. |
| Local panel | `http://lumen.local` (mDNS) or `http://lumen.lan` through its own DNS. A 6 to 12 digit PIN and a recovery code, a session with an HttpOnly/SameSite cookie, CSRF protection, Host checked on every route. After every 3 wrong PINs, a 5-minute wait, and unplugging does not reset the count. Changing the PIN asks for the current one, even with the panel open. Without the PIN, only the version and the waiting time are visible. |
| First access | A new LUMEN has no PIN: whoever opens the panel gets an assistant that creates the PIN, shows the recovery code once, sets a fixed IP and asks for the profile. The PIN can only be created in the first 30 minutes after power on. Holding BOOT for 10 s erases the PIN and the paired computers, goes back to an automatic IP and reopens the assistant. The family lists stay. No secret goes to the serial log. |
| Owner's settings | "Always allow" and "always block" lists (block a whole platform, such as `tiktok.com`). |
| Computers | A single-use code in the panel connects the Windows app. They talk over UDP 5453 with AES-256-GCM (`main/pair.c`). Up to 8 computers. From 0.1.7 on, the app reports its version and the PC's name, and the Device tab shows who is connected. From 0.1.9 on, a packet recorded and sent again by another machine does not make the PC look connected. |
| OTA | A/B partitions and rollback are on. From 0.1.16 on, an update is only accepted if it is signed with the same RSA-3072 key as the running firmware, and never if its version is not higher. The check is done in software: hardware Secure Boot is off and no eFuse is written, so whoever has the board in hand can still flash anything over USB. |

Decision order: `lumen.local` → anti bypass → public lists → always
block (except what is in "always allow") → SafeSearch → filtered
upstream. "Always allow" never opens what the public lists block.

The site address (documentation and platform guide) is a single constant, `DOCS`, in
`main/web/index.html`. When empty, the links to it are hidden.

## Structure

```
firmware/                      ESP-IDF 5.4 project
  components/lumen_core/       portable logic (no ESP-IDF): hash, sets, list parser, DNS, policy
  main/                        W5500 Ethernet, DNS server, updater, NVS/PIN, web panel
  partitions.csv               nvs | ota_0 3 MB | ota_1 3 MB | blocklist 6 MB
test/                          tests that run on a PC
  test_core.c                  core unit checks (ASan + UBSan)
  test_blocklist.c             the firmware's blocklist.c over a failing flash and internet
  list_check.c                 runs the parser on real lists and tests domains
  dns_e2e.c + *.py             the firmware's dns_server.c on Linux against fake upstreams
  qemu/                        the whole firmware on an emulated ESP32-S3, against a fake internet
```

## Build

```bash
# with ESP-IDF v5.4.x installed
cd firmware
idf.py set-target esp32s3
idf.py build                              # makes an unsigned build/lumen_dns.bin

# sign with your own key (create it once and keep a copy: your next updates need it)
espsecure.py generate_signing_key --version 2 --scheme rsa3072 my-key.pem
espsecure.py sign_data --keyfile my-key.pem --version 2 build/lumen_dns.bin

# flash. Windows: COM3 etc.
cd build && esptool.py --chip esp32s3 -p /dev/ttyACM0 write_flash @flash_args
```

An unsigned build restarts in a loop: the firmware refuses to run without a signature, because
the key in its own signature is the one it uses to check updates. A board flashed with your key
takes updates signed by you and refuses the official ones. To go back, flash the official file over USB.

The mDNS component comes straight from GitHub (`espressif/esp-protocols`, tag
`mdns-v1.8.2`), so the build does not depend on the Espressif registry.

## Tests on a PC

```bash
cd test
make run                                  # core and list unit checks
pip install dnspython && make e2e         # the real DNS server against fake upstreams
make list_check && ./list_check hagezi.txt stevenblack.txt -- pornhub.com wikipedia.org
```

The whole firmware also runs emulated (Espressif's QEMU with `esp32s3`, in `$QEMU`):

```bash
cd test/qemu && ./run.sh build && ./all.sh   # about 10 minutes, 5 of them waiting for the PIN
```

The emulator has no W5500, LED or button. Those three can only be tested on the board.

## Known limits

- DNS cannot see inside platforms (Reddit, X, Telegram). The way out is to block the whole platform in "always block".
- DoH to a fixed IP (such as `8.8.8.8:443`) and VPNs by IP get around DNS. Really blocking them takes a rule in the router.
- Mobile data is covered only by the phone's DNS profile, which is not signed yet.
- The panel is HTTP: whoever is already on the network and intercepts traffic sees the PIN as it is typed.
- A network with IPv6 handed out by the router can go around LUMEN; turn off DNS over IPv6 in the router.

## Updating from the panel (GitHub Releases)

The device queries `https://api.github.com/repos/cassiodeveloper/lumen/releases/latest`
(the `LUMEN_GITHUB_REPO` constant in `main/lumen.h`) at startup, every 12 h and when the
Device screen is opened. To publish a version: a `vX.Y.Z` tag equal to `PROJECT_VER` and one asset
whose name ends in `-app-ota.bin`. The same release carries the Windows app; the board ignores the other files.
The "Update" button only becomes active when the tag is higher than the running version. The firmware refuses images from another project, without a valid signature, or not newer than the running one.
Both release files, `-app-ota.bin` and `-full.bin`, must be signed with the official key, which is not in this repository.

After the first update from the button, the board may be running from the second slot (`0x320000`). In that case,
flashing `-app-ota.bin` at `0x20000` over the cable does not change the version in use: erase the boot choice first
(`esptool.py erase_region 0xf000 0x2000`) or use the button. The PIN and settings stay.
