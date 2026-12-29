# Aurora NOC on Ubuntu

The release directory contains both Linux images in `docker.tar`, an image-only
Compose file, and a settings template. It starts with a fresh monitoring database
and no accounts. Targets, credentials, browser sessions, and workspace backups
belong to the deployment's Docker volume.

## Install

Install [Docker Engine and the Compose plugin for Ubuntu](https://docs.docker.com/engine/install/ubuntu/)
and enable Docker at boot with `sudo systemctl enable --now docker`. This
deployment uses rootful Docker for Linux host networking and packet capture.
Use the release that matches `uname -m` on the
**server** (`x86_64` → `linux/amd64`, `aarch64` → `linux/arm64`). The server
can load and launch the supplied images offline.

From the release directory, run the following as an operator with Docker access.

```sh
sha256sum -c SHA256SUMS
docker image load -i docker.tar
if [ ! -e .env ]; then install -m 600 .env.example .env; fi
docker compose config --quiet
docker compose up -d --wait --wait-timeout 120
docker compose ps
curl -fsS http://127.0.0.1:3000/api/health
docker compose exec backend python -m app.auth setup-code
```

The last command displays your one-time setup code. Open the dashboard using
the tunnel below, enter the code in **Set up Aurora NOC**, and choose a password.
Aurora creates the `admin` account and signs you in. After setup, the same page
opens the regular sign-in screen. Use **Users** to create individual accounts.
Reuse the same Compose project name
for upgrades to preserve its `monitor-data` volume. For a separate fresh
instance on that host, use a new Compose project and stop the old instance
first so the listener ports are available.

## Access from your computer

Both listeners bind to the server's loopback address. Use an SSH tunnel and
open [localhost:3000](http://localhost:3000) on your computer.

```sh
ssh -N -L 3000:127.0.0.1:3000 user@ubuntu-server
```

For a shared URL, terminate HTTPS at a reverse proxy on the Ubuntu host and
forward requests to `http://127.0.0.1:3000`, preserving the original `Host`.
Set `AURORA_WEB_ORIGIN=https://noc.example.com` and
`AURORA_SECURE_COOKIES=true` in `.env`, then apply with
`docker compose up -d --wait`. Provide your actual hostname with no trailing
slash. The browser uses the dashboard origin for every API call.

The Linux host network gives the backend access to LAN interfaces for passive
neighbor discovery. The backend retains `NET_RAW` for ping and packet capture,
plus `SETUID` and `SETGID` so tcpdump can drop privileges. The frontend runs
as a non-root user with all Linux capabilities dropped. Interactive TCI
browser import requires a separate desktop installation with Google Chrome.
Manual Calendar entries remain available in the container.

## Operate and update

- Check service health with `docker compose ps` and follow bounded logs with
  `docker compose logs --tail=100 -f`.
- Stop Aurora with `docker compose stop` and resume with `docker compose up -d --wait`.
- To recover administrator access, run
  `docker compose exec backend python -m app.auth reset-admin-password admin`.
- Before upgrading, back up the complete volume during a maintenance window.
  A full-volume backup includes the accounts database alongside monitoring
  data. Store the backup as confidential data. Aurora also offers workspace
  transfer in Settings for monitoring data.

```sh
umask 077
docker compose stop
docker compose run --rm --no-deps -T backend tar -C /app/data -czf - . > aurora-volume-backup.tgz
tar -tzf aurora-volume-backup.tgz >/dev/null
docker compose up -d --wait
```

Verify the incoming package checksum and load its images. In the existing
deployment directory, keep the project's `.env`, update `AURORA_VERSION`,
and apply the new `compose.yaml` with `docker compose up -d --wait`. Keep
the previous deployment files, image tar, and pre-upgrade volume backup
until verification is complete. To roll back after a data migration, stop
the current project first to release the listener ports. From a copy of the
previous release's deployment directory with its original settings, restore
the backup under a fresh Compose project name.

```sh
docker compose -p aurora-recovery run --rm --no-deps -T backend \
    tar -C /app/data -xzf - < /path/to/aurora-volume-backup.tgz
docker compose -p aurora-recovery up -d --wait
```

The checksum verifies file integrity. Obtain the release files and checksums
from a trusted distribution source.
