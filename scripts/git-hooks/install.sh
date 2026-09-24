#!/bin/sh
# .git/hooks is never tracked by git, so this hook doesn't survive a fresh
# clone (including the planned move to a new repo) on its own. Run this
# once after cloning to install it locally:
#   sh scripts/git-hooks/install.sh
set -e
REPO_ROOT="$(git rev-parse --show-toplevel)"
cp "$REPO_ROOT/scripts/git-hooks/pre-push" "$REPO_ROOT/.git/hooks/pre-push"
chmod +x "$REPO_ROOT/.git/hooks/pre-push"
echo "Installed pre-push hook (runs the regression suite before every push)."
