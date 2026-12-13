#!/usr/bin/env bash
set -euo pipefail

if [[ -n "${GITHUB_ACTIONS:-}" && -z "${GH_TOKEN:-}" ]]; then
    echo "::warning::Configure WINGET_TOKEN and retry distribution."
    exit 0
fi
here=$(cd "$(dirname "$0")" && pwd)
tag=${1:?expected rama-X.Y.Z}
version=$(bash "$here/release.sh" "$tag")
out=${2:-target/distribution}

upstream=microsoft/winget-pkgs
versions=$(gh api "repos/$upstream/contents/manifests/p/Plabayo/Rama" --jq '.[].name')
prs=$(gh search prs Plabayo.Rama --repo "$upstream" --state open --match title --json title,url |
    jq -r --arg version "$version" '.[] | select(.title | split(" ") | index($version)) | .url')
if grep -Fxq "$version" <<< "$versions" || [[ -n "$prs" ]]; then
    echo "Already submitted Plabayo.Rama $version $prs"
    exit 0
fi

owner=$(gh api user --jq .login)
fork="$owner/winget-pkgs"
[[ "$(gh api "repos/$fork" --jq .parent.full_name)" == "$upstream" ]]
branch="rama-$version"
title="New version: Plabayo.Rama version $version"
dir="manifests/p/Plabayo/Rama/$version"
existing=$(gh api -X GET "repos/$upstream/pulls" -f head="$owner:$branch" --jq '.[].html_url')
if [[ -n "$existing" ]]; then
    echo "$existing"
    exit 0
fi

# WinGet Create's submit command requires syncing even when upstream
# workflow changes prevent a public_repo token from doing so.
gh repo sync "$fork" --source "$upstream" --branch master ||
  echo "::notice::Using the existing fork base for the new manifest directory."
# Use the caller's gh session without rewriting their global Git config.
export GIT_CONFIG_COUNT=1 GIT_CONFIG_KEY_0=credential.https://github.com.helper
export GIT_CONFIG_VALUE_0='!gh auth git-credential'
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
git clone --depth=1 --filter=blob:none --sparse --single-branch --branch master \
  "https://github.com/$fork.git" "$tmp/submission"
git -C "$tmp/submission" switch -c "$branch"
mkdir -p "$tmp/submission/$dir"
for file in Plabayo.Rama{,.installer,.locale.en-US}.yaml; do
  cp "$out/$dir/$file" "$tmp/submission/$dir/"
  git -C "$tmp/submission" add --sparse "$dir/$file"
done
id=$(gh api user --jq .id)
git -C "$tmp/submission" -c user.name="$owner" -c user.email="$id+$owner@users.noreply.github.com" \
  commit -m "$title"
git -C "$tmp/submission" push origin "$branch"
gh pr create --repo "$upstream" --base master --head "$owner:$branch" \
  --title "$title" --body "Release: https://github.com/${GH_REPO:-plabayo/rama}/releases/tag/$tag"
