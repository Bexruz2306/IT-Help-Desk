# 6. Internetga joylash: Netlify (frontend + domen) + Contabo VPS (backend)

## Arxitektura

```
 Foydalanuvchi brauzeri
        │  https://helpdesk-bexruz.com                 (bitta domen, Netlify'dan sotib olingan)
        ▼
 ┌──────────────── Netlify ────────────────┐
 │  /, /login, /tickets ...  → React (dist) │
 │  /api/*  ── proksi + x-nf-sign imzosi ───┼──►  https://api.helpdesk-bexruz.com
 └──────────────────────────────────────────┘          Contabo VPS (Ubuntu 24.04)
                                                        Caddy :443 (Let's Encrypt)
                                                          └─► uvicorn 127.0.0.1:8000 (systemd)
                                                                └─► SQLite /var/lib/it-helpdesk/
```

**Nima uchun proksi?** Brauzer faqat sayt domeni bilan ishlaydi. Shuning uchun sessiya cookie’si (`HttpOnly; Secure; SameSite=Lax`), CSRF token va `Origin` tekshiruvi lokal muhitdagidek o‘zgarishsiz ishlaydi, CORS kerak emas.

**Nima uchun imzo?** Netlify har bir proksi so‘roviga `NETLIFY_PROXY_SECRET` bilan HS256 imzolangan `x-nf-sign` sarlavhasini qo‘shadi. Backend (`backend/app/security/proxy.py`) imzosiz so‘rovlarni **403** bilan rad etadi:
- `api.<domen>` ga to‘g‘ridan-to‘g‘ri murojaat qilib bo‘lmaydi;
- `X-Forwarded-For` faqat imzo to‘g‘ri bo‘lsa hisobga olinadi, shuning uchun soxta IP bilan brute-force cheklovini aylanib o‘tib bo‘lmaydi.

**Nima uchun Contabo?** VPS doimo yoqiq turadi: backend “uxlamaydi” va SQLite bazasi diskda saqlanib qoladi (Render free’dagi kabi har deploy’da o‘chmaydi).

Repozitoriydagi fayllar:

| Fayl | Vazifasi |
|---|---|
| `netlify.toml` | Frontend build, `/api/*` proksi (imzoli), SPA yo‘naltirish, xavfsizlik sarlavhalari |
| `deploy/contabo/setup.sh` | VPS’ni bitta buyruq bilan sozlash: Python, Caddy (HTTPS), firewall, servis, `.env`, seed |
| `deploy/contabo/it-helpdesk.service` | systemd: backend avtomatik ishga tushadi, qulasa qayta ko‘tariladi |
| `deploy/contabo/update.sh` | GitHub’dagi yangi kodni serverga olish |
| `deploy/contabo/backup.sh` | Kunlik SQLite zaxira nusxasi (14 kun) |

---

## 0-qadam. Tayyorgarlik

1. Kod GitHub’da bo‘lishi kerak (`git push origin main`). Server kodni GitHub’dan oladi.
2. Repozitoriy **private** bo‘lsa, serverda kodni yuklab olish uchun GitHub token kerak bo‘ladi (1-qadam, 4-band).

## 1-qadam. Domen → Netlify

1. https://app.netlify.com → **Add new site → Import an existing project → GitHub** → `IT-Help-Desk` → **Deploy**.
   Build sozlamalari `netlify.toml` dan olinadi. Hozircha `/api` ishlamaydi, bu normal.
2. **Domain management → Add a domain → Register a new domain**. Masalan `helpdesk-bexruz.com` (≈ $10–15/yil).
   Netlify domenni saytga o‘zi ulaydi, DNS’ni o‘zi boshqaradi va HTTPS sertifikatini o‘zi beradi.
   > `.uz` domeni Netlify’da sotilmaydi. Uni uz-domen sotuvchidan olsangiz, NS-yozuvlarini Netlify DNS’ga yo‘naltiring yoki quyidagi A/CNAME yozuvlarini o‘sha yerda qo‘shing.
3. **Domains → (domeningiz) → DNS settings → Add new record**:

   | Type | Name | Value |
   |---|---|---|
   | `A` | `api` | Contabo VPS IP manzili |

   Bu `api.helpdesk-bexruz.com` ni serverga yo‘naltiradi. Tekshirish: `nslookup api.helpdesk-bexruz.com` VPS IP’ni ko‘rsatishi kerak (5–30 daqiqa).

## 2-qadam. Backend → Contabo VPS

1. Contabo’da VPS buyurtma qiling. **Image: Ubuntu 24.04** (Python 3.12 shunda bor). Eng kichik tarif yetadi.
2. Emaildagi IP va root paroli bilan kiring:
   ```bash
   ssh root@<VPS-IP>
   ```
3. O‘rnatish skriptini yuklab, ishga tushiring (domenlarni o‘zingiznikiga almashtiring):
   ```bash
   curl -fsSLO https://raw.githubusercontent.com/Bexruz2306/IT-Help-Desk/main/deploy/contabo/setup.sh
   bash setup.sh api.helpdesk-bexruz.com https://helpdesk-bexruz.com
   ```
   **Muhim:** skript oxirida chiqadigan ikki qiymatni saqlab qo‘ying:
   - `NETLIFY_PROXY_SECRET` (3-qadamda Netlify’ga qo‘yiladi);
   - demo foydalanuvchilar paroli.
4. Repozitoriy private bo‘lsa: GitHub → Settings → Developer settings → **Fine-grained token** (faqat shu repo, *Contents: Read*) yarating va shunday ishga tushiring:
   `REPO=https://<TOKEN>@github.com/Bexruz2306/IT-Help-Desk.git bash setup.sh ...`
5. Tekshiring:
   - `https://api.helpdesk-bexruz.com/api/health` → `{"ok":true}`;
   - `https://api.helpdesk-bexruz.com/api/auth/me` → **403**. Bu to‘g‘ri: to‘g‘ridan-to‘g‘ri murojaat yopiq.

## 3-qadam. Netlify’ni backendga ulash

1. `netlify.toml` da backend manzilini yozing, keyin commit + push qiling:
   ```toml
   to = "https://api.helpdesk-bexruz.com/api/:splat"
   ```
2. Netlify → **Site configuration → Environment variables → Add variable**:
   - Key: `NETLIFY_PROXY_SECRET`
   - Value: setup.sh chiqargan qiymat (serverdagi bilan **aynan bir xil**)
   - Scopes: **Runtime** belgilangan bo‘lishi **shart**. Usiz imzo qo‘shilmaydi va hamma so‘rov 403 oladi.
3. **Deploys → Trigger deploy → Deploy site**.
4. `https://helpdesk-bexruz.com` ni oching → `admin@helpdesk.local` + demo parol bilan kiring.

## 4-qadam. Google orqali kirish

Google Cloud Console → **Credentials** → OAuth client (lokaldagi client’ga qo‘shsangiz ham bo‘ladi):
- **Authorized JavaScript origins:** `https://helpdesk-bexruz.com`
- **Authorized redirect URIs:** `https://helpdesk-bexruz.com/api/auth/google/callback`

Serverda:
```bash
sudo nano /etc/it-helpdesk/backend.env     # GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET ni yozing
sudo systemctl restart it-helpdesk
```
*OAuth consent screen* “Testing” holatida bo‘lsa, faqat *Test users* ro‘yxatidagi akkauntlar kira oladi. Hamma kirishi uchun **Publish app** bosing.

## 5-qadam. Pochta (ro‘yxatdan o‘tish va parol tiklash uchun)

SMTP sozlanmasa, xatlar `/opt/it-helpdesk/backend/data/outbox/` ga faylga yoziladi va foydalanuvchiga yetib bormaydi. Gmail orqali:
1. Google akkaunt → **Security → 2-Step Verification** → **App passwords** → yangi parol (16 belgi).
2. `/etc/it-helpdesk/backend.env`:
   ```
   SMTP_HOST=smtp.gmail.com
   SMTP_USER=sizning@gmail.com
   SMTP_PASS=<app password>
   MAIL_FROM=IT Help Desk <sizning@gmail.com>
   ```
3. `sudo systemctl restart it-helpdesk`

## Kundalik ishlar

| Vazifa | Buyruq |
|---|---|
| Yangi kodni serverga olish (push’dan keyin) | `sudo bash /opt/it-helpdesk/deploy/contabo/update.sh` |
| Holat | `systemctl status it-helpdesk` |
| Loglar | `journalctl -u it-helpdesk -f` |
| Sozlamalar | `sudo nano /etc/it-helpdesk/backend.env` → `sudo systemctl restart it-helpdesk` |
| Zaxira nusxalar | `ls /var/backups/it-helpdesk/` (har kuni avtomatik, 14 kun saqlanadi) |
| Bazani tiklash | `sudo systemctl stop it-helpdesk` → nusxani `/var/lib/it-helpdesk/helpdesk.db` ga ko‘chiring → `chown helpdesk:helpdesk` → `start` |

Frontend esa o‘zi yangilanadi: GitHub’ga push qilganingizda Netlify avtomatik qayta build qiladi.

## Tekshirish ro‘yxati

- [ ] `https://<domen>` ochiladi, kirish sahifasida **Kirish / Ro‘yxatdan o‘tish** tablari bor
- [ ] Demo admin bilan kirish ishlaydi
- [ ] DevTools → Application → Cookies → `hd_sid`: **HttpOnly ✓, Secure ✓, SameSite=Lax**
- [ ] `https://api.<domen>/api/auth/me` → **403**
- [ ] `http://<VPS-IP>:8000` ochilmaydi (port tashqariga yopiq)
- [ ] Admin → Audit jurnalida IP manzil sizning haqiqiy IP’ingiz
- [ ] Google orqali kirish ishlaydi
- [ ] Impersonation: sariq banner chiqadi, auditda ikkala ID yoziladi

## Muammolar va yechimlar

| Belgi | Sabab | Yechim |
|---|---|---|
| Hamma API so‘rovi **403** “faqat sayt orqali…” | `NETLIFY_PROXY_SECRET` Netlify’da yo‘q, *Runtime* scope belgilanmagan yoki serverdagidan farq qiladi | Ikkala joyda bir xil qiymat, Netlify’da qayta deploy |
| Kirishda **403 csrf** | `backend.env` dagi `BASE_URL` sayt manziliga teng emas (masalan `www.` bilan/siz) | `BASE_URL=https://<domen>` (oxirida `/` siz) → restart |
| **502 / 504** | Backend ishlamayapti yoki `netlify.toml` dagi manzil noto‘g‘ri | `systemctl status it-helpdesk`, `curl https://api.<domen>/api/health` |
| Caddy sertifikat ololmadi | `api` A-yozuvi hali tarqalmagan yoki 80/443 yopiq | `nslookup api.<domen>`; `journalctl -u caddy -n 50`; kutib `systemctl restart caddy` |
| Google: `redirect_uri_mismatch` | Console’dagi URI noto‘g‘ri | `https://<domen>/api/auth/google/callback` aynan shunday bo‘lsin |
| setup.sh: “Python 3.12+ kerak” | VPS’da eski Ubuntu | Contabo panelida **Reinstall → Ubuntu 24.04** |

## Xavfsizlik bo‘yicha eslatma

- Sirlar (`APP_SECRET`, `NETLIFY_PROXY_SECRET`, `GOOGLE_CLIENT_SECRET`, `SMTP_PASS`, `SEED_DEMO_PASSWORD`) faqat serverdagi `/etc/it-helpdesk/backend.env` (`640 root:helpdesk`) va Netlify sozlamalarida turadi; repoda yo‘q (D2).
- Backend alohida `helpdesk` foydalanuvchisi nomidan, faqat `127.0.0.1:8000` da ishlaydi; tashqariga faqat Caddy (443) ochiq.
- `APP_SECRET` ni o‘zgartirmang: saqlangan TOTP sirlarini ochib bo‘lmay qoladi.
- SSH uchun parol o‘rniga kalit ishlating (`ssh-copy-id root@<IP>`) va `PasswordAuthentication no` qo‘ying.
