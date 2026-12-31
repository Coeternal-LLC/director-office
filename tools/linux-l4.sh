#!/bin/sh
# Legalese L4 build 126. Extract only the pinned interpreter and its license.
set -eu
cd "${1:?private output directory}"
url=https://github.com/legalese/l4-ide/releases/download/l4-ide-build-126/l4-vscode-linux-x64-1.7.126.vsix
curl -qfsSL --retry 3 "$url" -o l4.vsix
echo '89d9510a2df6d1f59923210293786ecb26883cbd8ca4541ddcfeeedf4afc4573  l4.vsix' | sha256sum -c -
unzip -p l4.vsix extension/bin/linux-x64/l4 >l4
unzip -p l4.vsix extension/LICENSE.txt >L4-LICENSE
echo 'e4e2c82bfe3717b01feac26e32e7a9303489c94e6aa63b95141fe66948e28ecb  l4' | sha256sum -c -
chmod 0555 l4
./l4 --version
