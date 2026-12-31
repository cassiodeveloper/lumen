# LUMEN for Windows 0.1.10

*[Leia em português](README.pt-BR.md)*

A Windows service that filters the computer's own DNS. GPL-3.0-or-later. The installer speaks Portuguese only for now; the [docs](https://projetolumen.org/docs/windows/) explain each screen in English.

- `core/`: lists, policy and DNS server. Runs and is tested on any system.
- `cmd/lumen/`: service, installer and Windows protections.

## What it does

1. DNS server on `127.0.0.1` (or `127.0.0.53` if the port is taken) with the same lists as the device.
2. At home, it asks LUMEN over an encrypted channel (UDP 5453). Away, it uses CleanBrowsing's family DoH and, if that fails, Cloudflare's.
3. Every 5 seconds it checks the DNS of each adapter and goes back to LUMEN if someone changed it.
4. Firewall: closes ports 53 and 853 to the outside, and 443 to known public DNS services.
5. Turns off DoH by policy in Chrome, Edge, Brave, Vivaldi and Firefox. The browser starts saying "managed by your organization".
   The firewall also closes encrypted DNS by IP to known public services (Google, Cloudflare, Quad9, NextDNS and others, IPv4 and IPv6; list in cmd/lumen/doh.go).
6. Opens a help page (white, PT/EN, with a crucifix if "I'm Catholic" is on in the panel) when an adult site is blocked, at most every 30 minutes.
7. A work VPN works with the filter on: the company's DNS only answers for names inside it (private address or company domain). Adult lists, SafeSearch and the family filter still apply. Commercial VPNs and proxies in the HaGeZi list stay blocked.

If the service stops, the PC's internet stops with it. That is on purpose: when in doubt, it blocks. If another program takes port 53 of the computer, LUMEN points Windows at an address where nobody answers (`192.0.2.1` or `100::1`) instead of letting that program answer.

## Pairing and home network

- The panel creates a single-use code that lasts 10 minutes. The PC's identifier and two AES-256-GCM keys (PBKDF2), one per direction, come from it. The code never crosses the network.
- Every 20 seconds, at home, the app tells LUMEN its version and the PC's name, inside the encrypted channel. The panel shows it in the Device tab (firmware 0.1.13 or newer; older ones ignore it).
- `estado.json` holds the key, and only SYSTEM and Administrators can read it. The file is created already locked.
- During installation, the home network is saved by the router's MAC. On any other network the app does not even look for LUMEN. Option 4 changes the home network, with confirmation.
- Internet DNS answers that point to a local network address are refused (DNS rebinding), except with a work VPN on.

## Known limits

- Whoever uses an administrator account can uninstall it. Real protection needs a standard account.
- Hotel or café Wi-Fi with a login page may not open that page.
- Work VPN: if the company network blocks the internet family filter, public sites do not open with the VPN on. It errs on the side of blocking.
- Microsoft's Always On VPN with a name rule (NRPT) may not find internal names.
- WSL and virtual machines have their own network and are not reliably filtered.
- A VPN that works as a browser extension, if it is not in the list, and portable Tor are not stopped.
- Blocks added by hand in the panel apply to the PC only at home, until sync exists.
- Needs firmware 0.1.12 or newer. Without the code, the PC stays protected by the internet filter, but its blocks do not show up in the panel.
- The home network is the router's MAC, which can be copied. Whoever copies it only learns that this PC has a LUMEN: without the key, they cannot impersonate it.

## Build and test

    go test -race ./...
    LUMEN_LIVE=1 go test -run Live -v ./core
    LUMEN_IP=192.168.1.50 LUMEN_CODE=<code from the panel> go test -run Board -v ./core   # against a board
    cd cmd/lumen && go run github.com/tc-hib/go-winres@v0.3.3 simply --manifest cli --admin --arch amd64 --product-name LUMEN --file-description "LUMEN para Windows" --product-version 0.1.10 --file-version 0.1.10
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o LUMEN-Windows.exe .

## Credits

Portuguese verses on the help page: Bíblia Figueiredo, Toma e Lê edition (tomaele.com.br), excerpts. License CC BY 4.0. English: Douay-Rheims, public domain.
