#!/usr/bin/env bash
set -euo pipefail
: "${HF_SPACE_DEPLOY_TOKEN:?Set a fine-grained write token for lu-loen/alex in GitHub Actions secrets.}"
: "${GITHUB_SHA:?Missing GitHub commit SHA}"
[[ "$GITHUB_SHA" =~ ^[0-9a-f]{40}$ ]]
[[ "$(git rev-parse HEAD)" == "$GITHUB_SHA" ]]
main_is_current() {
  local latest
  latest="$(git ls-remote --exit-code origin refs/heads/main)"
  [[ "${latest%%[[:space:]]*}" == "$GITHUB_SHA" ]]
}
if ! main_is_current; then
  echo "main has moved or cannot be confirmed; skipping this older deployment."
  exit 0
fi

python3 - <<'PY'
import json, os, urllib.request
req = urllib.request.Request(
    "https://huggingface.co/api/spaces/lu-loen/alex",
    headers={"Authorization": "Bearer " + os.environ["HF_SPACE_DEPLOY_TOKEN"]},
)
with urllib.request.urlopen(req, timeout=20) as response:
    info = json.load(response)
if info.get("id") != "lu-loen/alex" or info.get("private") is not True or info.get("sdk") != "docker":
    raise SystemExit("Refusing to deploy: expected the private Docker Space lu-loen/alex")
PY

tmp="$(mktemp -d)"
trap 'rm -rf -- "$tmp"' EXIT
umask 077
cat > "$tmp/askpass" <<'ASKPASS'
#!/bin/sh
case "$1" in
  *Username*) printf '%s\n' lu-loen ;;
  *Password*) printf '%s\n' "$HF_SPACE_DEPLOY_TOKEN" ;;
  *) exit 1 ;;
esac
ASKPASS
chmod 700 "$tmp/askpass"
export GIT_ASKPASS="$tmp/askpass" GIT_TERMINAL_PROMPT=0
git -c credential.helper= clone --depth 1 --branch main https://huggingface.co/spaces/lu-loen/alex "$tmp/space"
env -u HF_SPACE_DEPLOY_TOKEN python3 deploy/huggingface/stage.py "$PWD" "$tmp/space"
git -C "$tmp/space" add -A
if git -C "$tmp/space" diff --cached --quiet; then
  echo "Space is already in sync."
  exit 0
fi
git -C "$tmp/space" -c user.name='tcpscope GitHub Actions' -c user.email='github-actions[bot]@users.noreply.github.com' commit -m "Deploy tcpscope ${GITHUB_SHA:0:12}"
if ! main_is_current; then
  echo "main moved during staging; leaving the Space unchanged."
  exit 0
fi
git -C "$tmp/space" -c credential.helper= push origin HEAD:refs/heads/main
echo "Pushed to lu-loen/alex. Hugging Face builds and starts the new image separately."
