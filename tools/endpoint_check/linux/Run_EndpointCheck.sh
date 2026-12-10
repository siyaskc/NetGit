#!/bin/sh
# Linux launcher for the Endpoint Check. Finds Python 3 and starts EndpointCheck_Linux.py.
# The script asks for root (sudo) by itself.
d=$(cd "$(dirname "$0")" && pwd)
if [ "$(uname -s)" != "Linux" ]; then
  echo "This launcher is for Linux. On Windows double-click Run_EndpointCheck.bat"
  exit 1
fi
if [ ! -f "$d/EndpointCheck_Linux.py" ]; then
  echo "ERROR: EndpointCheck_Linux.py is missing. Keep all files from the zip in the same folder."
  exit 1
fi
PY=""
for c in python3 python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1; then
    PY=$(command -v "$c"); break
  fi
done
if [ -z "$PY" ]; then
  echo "Python 3.6 or newer was not found on this system."
  echo "Install it, then run this again:"
  echo "  Debian/Ubuntu:  sudo apt install python3"
  echo "  RHEL/CentOS:    sudo dnf install python3   (or: sudo yum install python3)"
  exit 1
fi
exec "$PY" "$d/EndpointCheck_Linux.py" "$@"
