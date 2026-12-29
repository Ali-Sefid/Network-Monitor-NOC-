#!/bin/sh
set -eu

if [ "$#" -ne 2 ]; then
    printf 'Usage: %s VERSION linux/amd64|linux/arm64\n' "$0" >&2
    exit 2
fi

version=$1
platform=$2
case "$version" in
    ''|[.-]*|*[!a-zA-Z0-9_.-]*)
        printf 'VERSION must be a valid Docker image tag.\n' >&2
        exit 2
        ;;
esac
if [ "${#version}" -gt 128 ] || [ "$version" = latest ]; then
    printf 'Use a versioned tag of at most 128 characters.\n' >&2
    exit 2
fi
case "$platform" in
    linux/amd64|linux/arm64) ;;
    *) printf 'Unsupported platform: %s\n' "$platform" >&2; exit 2 ;;
esac

root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
destination="$root/dist/aurora-noc-$version-linux-${platform#linux/}"
if [ -e "$destination" ]; then
    printf 'Release directory already exists: %s\n' "$destination" >&2
    exit 1
fi
docker info >/dev/null
mkdir -p "$root/dist"
staging=$(mktemp -d "$root/dist/.docker-release.XXXXXX")
trap 'rm -rf "$staging"' EXIT
trap 'exit 1' HUP INT TERM

for component in backend frontend; do
    image="aurora-noc/$component:$version"
    docker build --pull --platform "$platform" \
        --label "org.opencontainers.image.title=Aurora NOC $component" \
        --label "org.opencontainers.image.version=$version" \
        --label "org.opencontainers.image.source=https://github.com/Ali-Sefid/Network-Monitor-NOC-" \
        --tag "$image" "$root/$component"
    actual_platform=$(docker image inspect --format '{{.Os}}/{{.Architecture}}' "$image")
    if [ "$actual_platform" != "$platform" ]; then
        printf 'Unexpected platform for %s: %s\n' "$image" "$actual_platform" >&2
        exit 1
    fi
done

docker image save --output "$staging/docker.tar" \
    "aurora-noc/backend:$version" "aurora-noc/frontend:$version"
cp "$root/deploy/ubuntu/compose.yaml" "$root/deploy/ubuntu/README.md" "$root/LICENSE" "$staging/"
cp "$root/frontend/THIRD_PARTY_NOTICES.md" "$staging/"
{
    printf 'AURORA_VERSION=%s\n' "$version"
    cat "$root/deploy/ubuntu/env.example"
} > "$staging/.env.example"
{
    printf 'Version: %s\nPlatform: %s\n' "$version" "$platform"
    for component in backend frontend; do
        image="aurora-noc/$component:$version"
        printf '%s %s\n' "$image" "$(docker image inspect --format '{{.Id}}' "$image")"
    done
} > "$staging/release-info.txt"
(
    cd "$staging"
    if command -v sha256sum >/dev/null 2>&1; then
        set -- sha256sum
    else
        set -- shasum -a 256
    fi
    "$@" docker.tar compose.yaml .env.example release-info.txt README.md LICENSE THIRD_PARTY_NOTICES.md
) > "$staging/SHA256SUMS"

mv "$staging" "$destination"
printf 'Docker release package: %s\n' "$destination"
