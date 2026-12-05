#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
if [[ $# != 1 || -z "$1" ]]; then echo "Usage: verify-iso-message-sets.sh EMPTY_OUTPUT_DIRECTORY" >&2; exit 2; fi
destination=$1
mkdir -p "$destination"
if [[ -n "$(ls -A "$destination")" ]]; then echo "Output directory must be empty" >&2; exit 2; fi
failed=0
while read -r name url; do
  [[ "$name" =~ ^[a-z0-9-]+$ ]]
  [[ "$url" =~ ^https://www\.iso20022\.org/message-set/[0-9]+/download$ ]]
  file="$destination/$name.zip"
  if ! final_url=$(curl --fail --silent --show-error --location --proto '=https' --proto-redir '=https' --connect-timeout 10 --max-time 90 --max-filesize 104857600 --output "$file.part" --write-out '%{url_effective}' "$url"); then
    printf 'PACKAGE_DOWNLOAD_FAILED %s\n' "$name"; rm -f "$file.part"; failed=1; continue
  fi
  if [[ "$final_url" != https://www.iso20022.org/* && "$final_url" != https://iso20022.org/* ]]; then
    printf 'UNAPPROVED_REDIRECT %s\n' "$name"; rm -f "$file.part"; failed=1; continue
  fi
  if ! unzip -Z1 "$file.part" > "$destination/$name.entries"; then
    printf 'PACKAGE_FORMAT_REJECTED %s\n' "$name"; rm -f "$file.part" "$destination/$name.entries"; failed=1; continue
  fi
  mv "$file.part" "$file"
  printf 'PACKAGE_DOWNLOADED %s %s\n' "$name" "$(sha256sum "$file" | cut -d' ' -f1)"
done < docs/iso20022/official-message-sets.txt
while read -r version url expected; do
  [[ "$version" =~ ^(pacs|camt|head|pain)\.[0-9]{3}\.[0-9]{3}\.[0-9]{2}$ ]]
  case "$version" in
    pacs.*) name=clearing-v09;;
    camt.056.*) name=exceptions-v09;;
    camt.*) name=cash-management-v08;;
    head.*) name=business-header-v02;;
    pain.*) name=request-to-pay-v07;;
    *) exit 2;;
  esac
  archive="$destination/$name.zip"
  [[ -f "$archive" ]] || continue
  mapfile -t matches < <(awk -F/ -v wanted="$version.xsd" '$NF==wanted' "$destination/$name.entries")
  if [[ ${#matches[@]} != 1 ]]; then printf 'PACKAGE_SCHEMA_AMBIGUOUS_OR_MISSING %s\n' "$version"; failed=1; continue; fi
  # Read exactly one expected member, never extract archive paths to disk.
  if ! unzip -p "$archive" "${matches[0]}" | head -c 4194305 > "$destination/$version.xsd.part"; then
    rm -f "$destination/$version.xsd.part"; failed=1; continue
  fi
  file="$destination/$version.xsd.part"
  if [[ $(wc -c < "$file") -gt 4194304 ]] || ! grep -Fq "targetNamespace=\"urn:iso:std:iso:20022:tech:xsd:$version\"" "$file"; then
    printf 'PACKAGE_SCHEMA_REJECTED %s\n' "$version"; rm -f "$file"; failed=1; continue
  fi
  actual=$(sha256sum "$file" | cut -d' ' -f1)
  mv "$file" "$destination/$version.xsd"
  printf '%s  %s.xsd\n' "$actual" "$version" >> "$destination/OFFICIAL.sha256"
  if [[ "$expected" == UNPINNED ]]; then printf 'PACKAGE_DOWNLOADED_UNPINNED %s %s\n' "$version" "$actual"
  elif [[ "$actual" == "$expected" ]]; then printf 'PACKAGE_BYTE_MATCH %s %s\n' "$version" "$actual"
  else printf 'PACKAGE_HASH_MISMATCH %s expected=%s actual=%s\n' "$version" "$expected" "$actual"; failed=1
  fi
done < docs/iso20022/official-endpoints.txt
exit "$failed"
