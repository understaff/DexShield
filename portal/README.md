# DexShield — portal de licencias

Portal **gratuito** de registro/licencia. Emite una *license key* a quien se
registra y anota el uso, para que el autor sepa **quién usa DexShield**.

> DexShield es open-source: esto **no es DRM** (es forkeable). Es un registro
> cortés + analítica de uso, no un candado imponible. Para control duro habría
> que distribuir binarios cerrados.

## Privacidad

El CLI de DexShield envía a `POST /api/validate` únicamente:

- la **license key**,
- un **hash del equipo** (SHA-256 de hostname+usuario+arch, truncado — no reversible a datos personales),
- la **versión** de la herramienta,
- el **nombre del SO**.

Nunca envía el APK, su código, cadenas ni material de llave.

## Levantar (Docker)

```bash
cd portal
DEXSHIELD_ADMIN_TOKEN=un-token-secreto docker compose up -d --build
```

- Alta de usuarios: `http://localhost:8080/`
- Panel de quién lo usa: `http://localhost:8080/admin` (header `Authorization: Bearer <ADMIN_TOKEN>` o `?token=<ADMIN_TOKEN>`)
- JSON: `GET /api/stats` (mismo token)

Datos persistidos en el volumen `dexshield-data` (`/data/dexshield.db`, SQLite).

## Sin Docker

```bash
cd portal
npm install
ADMIN_TOKEN=un-token-secreto npm start
```

## API

| Método | Ruta | Body | Respuesta |
|--------|------|------|-----------|
| POST | `/api/register` | `{name, email, company?}` | `{key, existing}` |
| POST | `/api/validate` | `{key, machineId, version, os}` | `{valid}` |
| GET | `/api/stats` | — (admin) | `{total, users[]}` |
| GET | `/admin` | — (admin) | tablero HTML |
| GET | `/healthz` | — | `{ok:true}` |

Una key por email (idempotente). Revocar: `UPDATE licenses SET revoked=1 WHERE email=...`.

## Apuntar el CLI a este portal

En `dexshield.yml`:

```yaml
licensing:
  mode: soft            # off | soft | hard
  endpoint: http://tu-servidor:8080
  # key: DXS-...        # o env DEXSHIELD_LICENSE / ~/.dexshield/license
```
