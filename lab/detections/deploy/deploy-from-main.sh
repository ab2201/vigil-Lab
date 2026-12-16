#!/usr/bin/env bash
# Pull-based continuous delivery for vigil-lab detections. Runs on the lab host, inside WSL
# (Ubuntu-24.04), from a systemd timer (vigil-detect-deploy.timer) every 15 minutes.
#
# It keeps a separate, clean clone of the repository (not the one you edit in), moves it
# to the newest origin/main, and deploys. GitHub never connects in; this only pulls.
#
#   VIGIL_DEPLOY_CLONE   the deploy clone (default ~/vigil-lab-deploy)
#   VIGIL_DEPLOY_ENV     the env file with the Wazuh API login (default ~/.config/vigil-detect/deploy.env)
set -euo pipefail

CLONE="${VIGIL_DEPLOY_CLONE:-$HOME/vigil-lab-deploy}"
ENV_FILE="${VIGIL_DEPLOY_ENV:-$HOME/.config/vigil-detect/deploy.env}"

cd "$CLONE"
git fetch --quiet origin main
# Only ever fast-forward: if someone rewrote main's history, stop and let a person look.
if ! git merge-base --is-ancestor HEAD origin/main; then
  echo "origin/main is not a fast-forward of the deployed commit; not deploying" >&2
  exit 2
fi
git checkout --quiet --detach origin/main

cd lab/detections
exec python3 -m vigil_detect deploy --env-file "$ENV_FILE" "$@"
