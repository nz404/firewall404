#!/bin/sh
set -eu

# The release tag must point at the commit being packaged.
tag=${RELEASE_TAG:-}
if [ -n "$tag" ]; then
    head=$(git rev-parse --verify HEAD)
    tagged=$(git rev-parse --verify "refs/tags/$tag^{commit}")
    if [ "$head" != "$tagged" ]; then
        echo "Release tag does not match HEAD" >&2
        exit 1
    fi
elif git rev-parse --verify HEAD >/dev/null 2>&1 && git diff --quiet HEAD -- internal/identity/VERSION; then
    tag=$(git describe --tags --exact-match --match 'v[0-9]*' HEAD 2>/dev/null || :)
fi
source_version=$(cat internal/identity/VERSION)
if [ -z "$tag" ]; then
    tag="v$source_version"
elif [ "$tag" != "v$source_version" ]; then
    echo 'Release tag does not match internal/identity/VERSION' >&2
    exit 1
fi
if ! printf '%s\n' "$tag" | grep -Exq 'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'; then
    echo 'Use a stable vMAJOR.MINOR.PATCH tag' >&2
    exit 1
fi
printf '%s\n' "${tag#v}"
