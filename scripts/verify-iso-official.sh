#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || -z "$1" ]]; then echo "Usage: verify-iso-official.sh EMPTY_OUTPUT_DIRECTORY" >&2; exit 2; fi
destination=$1
mkdir -p "$destination"
if [[ -n "$(ls -A "$destination")" ]]; then echo "Output directory must be empty" >&2; exit 2; fi
manifest=docs/iso20022/official-endpoints.txt
failed=0
while read -r version url expected; do
  [[ "$version" =~ ^(pacs|camt|head|pain)\.[0-9]{3}\.[0-9]{3}\.[0-9]{2}$ ]]
  [[ "$url" =~ ^https://www\.iso20022\.org/message/[0-9]+/download$ ]]
  file="$destination/$version.xsd"
  if ! final_url=$(curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 45 --retry 1 --max-filesize 4194304 --output "$file.part" --write-out '%{url_effective}' "$url"); then
    printf 'DOWNLOAD_FAILED %s\n' "$version"; rm -f "$file.part"; failed=1; continue
  fi
  if [[ "$final_url" != https://www.iso20022.org/* && "$final_url" != https://iso20022.org/* ]]; then
    printf 'UNAPPROVED_REDIRECT %s\n' "$version"; rm -f "$file.part"; failed=1; continue
  fi
  if ! grep -Fq "targetNamespace=\"urn:iso:std:iso:20022:tech:xsd:$version\"" "$file.part"; then
    printf 'NAMESPACE_MISMATCH %s\n' "$version"; rm -f "$file.part"; failed=1; continue
  fi
  actual=$(sha256sum "$file.part" | cut -d' ' -f1)
  mv "$file.part" "$file"
  printf '%s  %s.xsd\n' "$actual" "$version" >> "$destination/OFFICIAL.sha256"
  if [[ "$expected" == UNPINNED ]]; then
    printf 'DOWNLOADED_UNPINNED %s %s\n' "$version" "$actual"
  elif [[ "$actual" == "$expected" ]]; then
    printf 'BYTE_MATCH %s %s\n' "$version" "$actual"
  else
    printf 'HASH_MISMATCH %s expected=%s actual=%s\n' "$version" "$expected" "$actual"
    failed=1
  fi
done < "$manifest"
exit "$failed"
