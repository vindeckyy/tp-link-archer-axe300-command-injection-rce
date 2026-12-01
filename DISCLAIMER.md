# Legal Disclaimer and Terms of Use

**Project:** `tp-link-axe300-rce-findings`
**Last updated:** December 2026

> **Read this before using this repository.** This document is a risk notice and terms of use,
> not legal advice. No disclaimer can guarantee complete legal protection. If you need legal
> certainty, consult a qualified lawyer in your jurisdiction.

By accessing, cloning, downloading, copying, running, or otherwise using this repository —
including its code, scripts, documentation, evidence files, and links (collectively the
**"Repository"**) — you agree to the terms below. If you do not agree, do not access or use the
Repository.

---

## 1. No legal advice

Nothing in this Repository is legal advice. It describes technical behaviour observed on one
specific device and firmware version. Your situation, jurisdiction, device, and contractual
obligations may be different. Consult a qualified lawyer before relying on anything here.

## 2. Authorised use only

Use the Repository only against hardware you own, or hardware for which you have **explicit,
documented authorisation** from the owner to test it. Authorisation to access a device is not
the same as authorisation to compromise it, to persist on it, to disrupt it, or to use it to
reach anything else — confirm the scope of permission in writing before you start.

## 3. No warranty

The Repository is provided **"as is"**, without warranty of any kind, express or implied,
including but not limited to the warranties of merchantability, fitness for a particular
purpose, and non-infringement. Code is provided for educational and defensive purposes. It may
not work on your device, firmware, or configuration, and it may behave differently from the
observations recorded here.

## 4. Limitation of liability

To the maximum extent permitted by law, the author and contributors shall not be liable for any
claim, damages, loss of data, loss of profit, loss of service, service interruption, damage to
equipment, or other direct or indirect, incidental, special, exemplary, or consequential
damages, whether in an action of contract, tort (including negligence), strict liability, or
otherwise, arising out of or in connection with the use of, or inability to use, the
Repository or any content in it — even if the author has been advised of the possibility of
such damages.

## 5. You are responsible for what you run

You are solely responsible for the commands you send and the devices you send them to. The
Repository includes techniques that execute arbitrary commands as root on networking equipment.
Running them can permanently alter a device, expose network traffic, disrupt connectivity, or
render hardware unusable. Some techniques used here require changing device configuration
that the vendor's UI deliberately locks down, and some of those changes persist across
reboots.

## 6. Keep a recovery path

Before running anything in this Repository against a device you depend on, make sure you can
recover it: know the reset button works, keep the original configuration backup, and do not
test on a device that is your only path to the internet for yourself or anyone else.

## 7. Disclosure and reporting

The findings here were reported to TP-Link's Product Security Team on **2026-10-26**. TP-Link supplied a pre-release firmware build on **2026-11-30**, and we verified the fix that day; see [`RETEST.md`](RETEST.md). The direct URL of that pre-release image is intentionally not reproduced in this Repository, and no public advisory or CVE had been issued at the time of writing. If you find a bug that affects other users, give the vendor a reasonable window to ship a fix before publishing details. Do not publish vendor pre-release material or private report threads.

## 8. No affiliation

This Repository is an independent research artefact. It is not affiliated with, endorsed by,
sponsored by, or approved by TP-Link Technologies or any other vendor, and no vendor has
reviewed or validated any statement in it.

## 9. Trademarks

Product names, logos, and brands referenced here are the property of their respective owners
and are used for identification only. Their use does not imply endorsement.

## 10. Severability

If any provision of this document is held unenforceable, the remaining provisions remain in
effect, and the unenforceable provision shall be modified only to the minimum extent necessary
to make it enforceable.
