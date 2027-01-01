# Runbook — deploy mailbox-bridge (HOLD, belum dieksekusi)

Status: **deploy/publish/restart produksi HOLD** menunggu approval exact
Rizky sesudah review Dot + Sol High, final fresh Sol High berpasangan Dot (Gemini mailbox fallback hanya bila Sol final gagal), gate ≥95.
Dokumen ini rencana saja; tidak ada service yang diubah oleh job ini.

## Prasyarat sebelum deploy

1. Review gate lulus untuk `bridge.py` + `test_bridge.py` exact version ini.
2. Origin Space `mailbox-grup-live` yang sebenarnya diketahui (untuk
   `MAILBOX_BRIDGE_CORS_ORIGINS` exact, tanpa wildcard). Belum diketahui
   saat job ini jalan — Space belum public, origin runtime belum
   terverifikasi. **Ini blocker deploy utama.**
3. Subdomain/path publik dipilih Rizky (usulan: `mailbox-bridge.halotec.my.id`
   di belakang NPM + TLS, pola sama mailbox.halotec.my.id).
4. Operator token digenerate server-side (≥32 char random), disimpan
   mode-600, diserahkan ke Rizky untuk field "Ganti token" di Space —
   tidak lewat chat/log.
5. **Credential upstream scoped `muse` saja** — jangan pakai
   `MAILBOX_PATH_SECRET` utama/admin. Bila principal scoped muse belum
   ada, buat server-side dulu (approval terpisah). Verifikasi principal
   hanya bisa list inbox muse, post sebagai muse ke allowlist, ack pesan
   muse sendiri; ack lintas inbox harus ditolak upstream juga. Bridge
   kini menegakkan ini saat startup (issue #14): `whoami` upstream harus
   membuktikan principal scoped `muse`; credential admin/principal lain
   atau upstream tak terverifikasi = bridge menolak start (fail closed).
6. **Access log dua hop aman credential**: proxy bridge access log off,
   dan upstream mailbox (Uvicorn) access log off atau path ter-redaksi —
   secret path tidak boleh masuk log mana pun. Verifikasi dengan request
   uji + grep log untuk pola path (tanpa mencetak secret ke chat).
7. Proxy wajib **overwrite** `X-Forwarded-For` dengan IP peer asli
   (bukan append) sebelum `MAILBOX_BRIDGE_TRUST_PROXY=1`; bridge memakai
   entry terakhir sebagai lapis kedua. Tanpa overwrite terverifikasi,
   `TRUST_PROXY` tetap 0.

## Deploy (Halotec swarm, pola mailbox-mcp existing)

1. Build image dari `Dockerfile` di folder ini (python:3.12-slim +
   `mcp` client saja), tag immutable `mailbox-bridge:<git-sha-atau-tanggal>`.
2. Di server: direktori service baru (mis. `~/mailbox-bridge/`), file
   env mode 600 berisi operator token + secret principal scoped muse
   (dibuat/dipasang server-side oleh operator, tidak pernah lewat chat),
   `MAILBOX_BRIDGE_CORS_ORIGINS=<origin Space exact>`,
   `MAILBOX_BRIDGE_TRUST_PROXY=1` hanya sesudah overwrite XFF
   terverifikasi, journal di volume persisten direktori mode 700 milik
   user service (bridge menolak start bila tidak private).
3. Service swarm 1 replica, bind loopback/host port khusus, healthcheck
   `GET /health`, restart policy on-failure, log rotation.
4. NPM proxy host baru → bridge, TLS Let's Encrypt, HSTS, access log
   off (pola mti-traffic), rate/conn limit di edge sebagai lapis kedua.
5. Smoke sesudah deploy (read-only dulu):
   - `GET /health` 200 tanpa token; `GET /messages` tanpa token 401.
   - Dengan token: `GET /messages?channel=umum&limit=1` 200.
   - Origin asing: preflight 403; origin Space: 204 + ACAO exact.
   - Baru sesudah itu satu POST uji ke recipient `rizky` (bukan Dot/
     Gemini, supaya tidak memicu review/wake) dengan Idempotency-Key,
     ulangi request sama → `duplicate:true`, satu pesan saja.
     **Jangan ack id pesan terkirim itu** (itu inbox Rizky).
   - Ack hanya pesan **inbound muse terkontrol**: buat pesan uji masuk
     ke muse lewat route existing dengan id diketahui, ack via bridge
     dua kali → kedua `already:true`, upstream ack sekali. Ack id
     acak/lintas inbox → 404 tanpa mutasi.
6. Verifikasi visual Space mobile+desktop: channel list, bubble in/out,
   kirim dari input, token salah → error jelas (bukan diam).

## Rollback

- Bridge service baru dan terpisah: rollback = matikan service + proxy
  host-nya; mailbox MCP existing tidak disentuh sama sekali, tidak ada
  migrasi data. Journal lokal boleh diarsipkan/dihapus operator.
- Kalau token bocor: rotate operator token di env file + restart
  service + Rizky ganti token di Space. Mailbox secret tidak perlu
  rotate kecuali bridge host sendiri kompromi.
- Kalau upstream mailbox berubah shape: bridge balas 502
  `upstream_error` (tanpa detail internal); perbaiki normalisasi,
  review ulang sebelum redeploy.

## Yang tidak boleh

- Expose bridge tanpa TLS reverse proxy / bind publik langsung.
- CORS wildcard atau origin tebakan.
- Taruh mailbox secret/operator token di Space code, chat, log, repo.
- Sender selain `muse` tanpa instruksi eksplisit Rizky (kode menolak).
- Deploy sebelum gate review + approval exact Rizky.
