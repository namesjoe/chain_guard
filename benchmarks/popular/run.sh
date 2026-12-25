#!/usr/bin/env bash
# False positives on popular clean packages: import the pinned packages of packages.txt
# under the guard, first by their top-level modules, then with the imports real code uses
# (make_typical.py). Usage: benchmarks/popular/run.sh
# Results: benchmarks/results/popular-{top,typical}.json. Needs Docker, about 1 GB.
#
# Packages are installed from wheels only (no package code runs) into the Docker volume
# chain-guard-popular, which is reused: remove it after changing packages.txt
# (docker volume rm chain-guard-popular). The imports run without network, with a
# read-only root and fake secrets, like in run_isolated.sh.
set -eu
cd "$(dirname "$0")/../.."
VOLUME=chain-guard-popular
OUT=$(pwd)/benchmarks/results
mkdir -p "$OUT"
docker build -q -f benchmarks/Dockerfile -t chain-guard-bench . >/dev/null
# GitPython cannot be imported without git, with or without the guard.
docker build -q -t chain-guard-bench-popular - >/dev/null <<'EOF'
FROM chain-guard-bench
USER root
RUN apt-get update -q && apt-get install -qy --no-install-recommends git && rm -rf /var/lib/apt/lists/*
USER bench
EOF

docker run --rm -u 0 --entrypoint sh -v "$VOLUME:/data" -v "$(pwd)/benchmarks/popular:/in:ro" chain-guard-bench -c '
set -e
if [ ! -e /data/ready ]; then
  mkdir -p /data/site /data/samples
  pip install -q --no-cache-dir --no-compile --only-binary :all: --root-user-action=ignore \
    --disable-pip-version-check --upgrade --target /data/site -r /in/packages.txt
fi
python -I /in/split_site.py /data/site /data/samples /in/packages.txt
rm -rf /data/typical
python -I /in/make_typical.py /data/typical /data/typical_labels.json
chmod -R a+rX /data
touch /data/ready'

bench() {  # SAMPLES LABELS NAME
  docker run --rm \
    --network none \
    --read-only --tmpfs /tmp:rw,size=256m \
    --cap-drop ALL --security-opt no-new-privileges \
    --memory 3g --pids-limit 512 \
    -v "$VOLUME:/data:ro" -v "$OUT:/results" \
    chain-guard-bench-popular --samples "/data/$1" --extra-path /data/site --labels "/data/$2" \
    --timeout 60 --jobs 3 --out "/results/popular-$3.json"
}
bench samples labels.json top
bench typical typical_labels.json typical
