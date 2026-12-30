# LUMEN

A DNS filter that blocks pornography across the whole home. Site: [projetolumen.org/en/device](https://projetolumen.org/en/device/) · Documentation: [projetolumen.org/docs](https://projetolumen.org/docs/)

*[Leia em português](README.pt-BR.md)*

## Found a bug? Report it here

It takes about 5 minutes. Every bug reported here helps protect one more home.

### 1. Check if there is already a fix

Open [Troubleshooting](https://projetolumen.org/docs/troubleshooting/). The most common cases are there, step by step.

Some cases are solved elsewhere:

- **An adult site opened:** follow [these steps](https://projetolumen.org/docs/troubleshooting/#leak). Most of the time the device was not using LUMEN, or the site is not in the public lists yet.
- **A good site got blocked:** the fix belongs in [the public list](https://projetolumen.org/docs/troubleshooting/#false-positive) that blocked it.

### 2. Check if someone already reported it

Search the [open bugs](https://github.com/cassiodeveloper/lumen/issues). Found yours? Comment there with what happens in your home.

### 3. Write down four things

1. **The version.** In the LUMEN panel (`http://lumen.local`), open **Device**. It shows the firmware version and the Windows app version.
2. **The color of the light** on LUMEN when the problem happened.
3. **What you did**, step by step, until the problem showed up.
4. **What appeared** and what you expected to see. If there was an error message, copy the text.

### 4. Remove what is private

**Everything you write here is public, along with your GitHub username.** Before sending, remove from the text and images:

- your PIN and recovery code;
- the code and QR used to connect a computer or phone;
- names of blocked sites and your history;
- your Wi-Fi name, and names of people and computers.

The panel's **Home** screen shows the most recently blocked sites. Crop that part out.

### 5. Send it

1. Sign in to GitHub. No account? [Create one for free](https://github.com/signup). A nickname is fine.
2. Open the [bug form](https://github.com/cassiodeveloper/lumen/issues/new?template=bug.yml).
3. Fill it in and click the green button to send.

If something is missing, the question comes on the bug page itself. GitHub notifies you by email.

## Found a security flaw?

If there is a way to bypass the filter, find out the PIN or get into someone else's LUMEN, **do not open a public bug**. Use the [private report](https://github.com/cassiodeveloper/lumen/security/advisories/new), which only the project maintainers can read. GitHub asks for at least one CWE, the code for the type of flaw. Not sure which? Use **CWE-693** if the filter was bypassed, or **CWE-287** if it involves the PIN or access to the panel. We correct it later if needed.

## What is in this repository

| Folder | What it is |
|---|---|
| [`firmware/`](firmware/README.md) | Firmware for the Waveshare ESP32-S3-ETH board, in C with ESP-IDF |
| [`test/`](firmware/README.md#tests-on-a-pc) | Firmware tests that run on a PC |
| [`windows/`](windows/README.md) | Windows app, in Go |
| `site/` | What is live at projetolumen.org. Every change to it publishes the site again |

Ready-to-use files (firmware, Windows app and 3D files for the case) are in the [latest release](https://github.com/cassiodeveloper/lumen/releases/latest). License: [GPL-3.0](LICENSE).
