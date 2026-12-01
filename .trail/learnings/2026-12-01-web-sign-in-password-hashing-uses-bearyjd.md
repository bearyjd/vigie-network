---
title: "Web sign-in password hashing uses 32 MiB with three passes, not a bigger memory setting"
author: Bearyjd
date: 2026-12-01
branch: feat/ui-password-login
id: l-33312a3d
scope: repo
status: active
src: agent
touches:
  - server/src/vigie_api/ui_accounts.py
  - server/src/vigie_api/ui_credentials.py
---

## Decided
Password hashing for web sign-in uses the setting that spends more passes instead of more memory, because the design allows two checks at once inside a small container with one processor and half a gigabyte. One check measured about 0.14 s on the target host under that limit, inside the 0.1 to 0.5 s the design asks for.

## Tried and ruled out
Raising the memory cost: the next sizes up double or quadruple memory per check. Relying on the library's default memory limit: it rejects even this setting, so the limit has to be passed explicitly.

## Watch out
A developer machine's timing does not stand in for the target host. All accounts in one file share one setting, so changing it means resetting every password.

In the code: DEFAULT_PARAMS is n=32768, r=8, p=3; hashlib.scrypt needs maxmem (96 MiB here); the file loader bounds n to 16384..65536, r to 8, p to 1..5.
