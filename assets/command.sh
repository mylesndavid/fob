#!/bin/sh
# fob: runs the Fob that is plugged in. Installed by "fob install".
for d in "$FOB_ROOT" /Volumes/* /media/*/* /run/media/*/* /mnt/*; do
  if [ -n "$d" ] && [ -f "$d/fob.json" ] && [ -f "$d/fob" ]; then
    exec sh "$d/fob" "$@"
  fi
done
echo "fob: no Fob is plugged in" >&2
exit 4
