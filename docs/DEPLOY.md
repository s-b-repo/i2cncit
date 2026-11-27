# Deployment: containerised controller

This is the recommended way to run `i2cncit` for anything longer than a
one-afternoon exercise: a container, one volume, and every secret in the
environment.

## 1. Generate the three keys

```bash
python3 - <<'PY'
import base64, secrets
print("C2_TOKEN=", secrets.token_urlsafe(32))
print("C2_MASTER_KEY=", base64.b64encode(secrets.token_bytes(32)).decode())
print("C2_SECRET_KEY=", secrets.token_urlsafe(32))
PY
```

| Key | What it protects | If you lose it |
| --- | --- | --- |
| `C2_TOKEN` | the C2 API, the CLI, the GUI and the agents | rotate it everywhere |
| `C2_MASTER_KEY` | the data key, which encrypts every secret in the database | **every 2FA secret and identity secret is gone** — nothing recovers them |
| `C2_SECRET_KEY` | dashboard session cookies | sessions sign out; nothing is lost |

Write them into `.env` (git-ignored, and excluded from the image by
`.dockerignore`), and keep `C2_MASTER_KEY` somewhere you back up.

## 2. Run it

```bash
cp .env.example .env && $EDITOR .env
docker compose up -d
docker compose logs -f i2cncit
```

Probe it:

```bash
curl -fsS http://127.0.0.1:8080/
curl -fsS http://127.0.0.1:8080/ui/login -o /dev/null -w '%{http_code}\n'
docker compose exec i2cncit python3 cli.py --target 127.0.0.1 status
```

## 3. Create an operator, switch on 2FA, and issue a token

```bash
# Creates the account and prompts for a password twice.
docker compose exec -it i2cncit python3 cli.py operator add you --role admin

# Show the 2FA secret and its otpauth:// URI, once.
docker compose exec -it i2cncit python3 cli.py operator totp you

# Verify a code from your authenticator: this is what turns 2FA on.
docker compose exec -it i2cncit python3 cli.py operator totp-verify you 123456

# Print the token on the first line and a summary on stderr. Printed once.
docker compose exec i2cncit python3 cli.py token issue you ci --days 30
```

The token is printed once. Store it wherever your automation reads it; the
database holds only an argon2id digest.

Scripted use takes the password on stdin or from a file rather than as an
argument, because an argument is readable from `/proc/<pid>/cmdline` and stays
in shell history:

```bash
printf '%s' "$PASSWORD" | docker compose exec -T i2cncit \
  python3 cli.py operator add you --role admin --password-stdin

docker compose exec i2cncit python3 cli.py operator add you \
  --password-file /run/secrets/password
```

Passing both `--password-stdin` and `--password-file` is refused, as is
`--password-stdin` on a terminal (it would just block). `operator list` shows
accounts, their role, last login and whether 2FA is active.

## 4. Bind address and TLS

`docker-compose.yml` publishes `127.0.0.1:8080:8080` — loopback only. Inside
the container `C2_HOST=0.0.0.0`, because the container's own network interface
is not the host's; the host's binding is what decides exposure.

**Beyond loopback, put TLS in front.** The server supports TLS itself, or use
any reverse proxy:

```bash
docker compose run --rm -e C2_TLS_CERT=/data/tls.crt -e C2_TLS_KEY=/data/tls.key i2cncit
```

With no TLS, the dashboard login (which posts the token), every session cookie
and every command travel in clear text on the wire. `SESSION_COOKIE_SECURE`
engages automatically once TLS is on, which is why it is not the default here.

## 5. What lives in `/data`

| Path | Contents |
| --- | --- |
| `i2cncit.db` | operators, tokens, sessions, forum posts, the keyring |
| `bots.txt` | the merged bot roster |
| `commands.json` | queued commands |
| `shared_bots/` | peer rosters from i2psnark |
| `magnet_links.txt` | peer magnet links |
| `scope.json` | the engagement |
| `audit.log` | the operator audit trail |

Everything is under the volume, so a rebuild or upgrade loses nothing. None of
it enters an image: `.dockerignore` excludes these paths precisely because a
scope file names your client and a roster names their hosts.

The database file is **not** encrypted (SQLCipher is not a dependency). What is
encrypted is everything *inside* it that is reversible — the 2FA secrets and
the identity secrets — under a data key that is wrapped by `C2_MASTER_KEY` and
is itself not in the file. Combined with volume-level encryption at rest, that
is a reasonable posture; see `SECURITY.md` for what it does and does not cover.

## 6. Backups and key rotation

```bash
docker compose exec i2cncit sh -c 'sqlite3 /data/i2cncit.db ".backup /data/backup.db"'
```

Rotate the master key without touching the data (re-wraps the data key only).
The new key is printed so you can put it in `.env`:

```bash
docker compose exec i2cncit python3 cli.py db rotate-master
# or, to supply the new key rather than have one generated:
python3 cli.py db rotate-master --key-file /run/secrets/master
```

Rotate the data key, which re-encrypts every secret. The new key becomes
primary while the old one stays readable, so an interrupted rotation is
recoverable rather than corrupting:

```bash
docker compose exec i2cncit python3 cli.py db rotate-dek
docker compose exec i2cncit python3 cli.py db finish-rotation
```

Back up *before* the second command, and verify the server starts after it.
