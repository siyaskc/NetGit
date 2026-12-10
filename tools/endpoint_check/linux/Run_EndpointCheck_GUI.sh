#!/bin/sh
# Double-click launcher for Linux desktops: Yes/No question -> password box -> progress bar -> done message.
# Falls back to a terminal window if zenity/kdialog or pkexec is missing.
d=$(cd "$(dirname "$0")" && pwd)
case "$(basename "$d")" in linux) out=$(cd "$d/.." && pwd) ;; *) out="$d" ;; esac
TITLE="Endpoint Check"

PY=""
for c in python3 python3.13 python3.12 python3.11 python3.10 python3.9 python3.8 python3.7 python3.6 python; do
  if command -v "$c" >/dev/null 2>&1 && "$c" -c 'import sys; sys.exit(0 if sys.version_info >= (3, 6) else 1)' >/dev/null 2>&1; then
    PY=$(command -v "$c"); break
  fi
done

terminal_fallback() {
  for t in x-terminal-emulator gnome-terminal konsole xfce4-terminal mate-terminal lxterminal xterm; do
    if command -v "$t" >/dev/null 2>&1; then
      case "$t" in
        gnome-terminal) exec "$t" -- sh "$d/Run_EndpointCheck.sh" --in-terminal ;;
        xfce4-terminal|mate-terminal) exec "$t" -x sh "$d/Run_EndpointCheck.sh" --in-terminal ;;
        *) exec "$t" -e sh "$d/Run_EndpointCheck.sh" --in-terminal ;;
      esac
    fi
  done
  echo "No dialog tool or terminal found. Open a terminal here and run:  sh Run_EndpointCheck.sh"
  exit 1
}

if [ -z "$PY" ]; then
  MSG="Python 3.6 or newer was not found. Install it (sudo apt install python3 / sudo dnf install python3) and try again."
  if command -v zenity >/dev/null 2>&1; then zenity --error --title="$TITLE" --text="$MSG" --width=420
  elif command -v kdialog >/dev/null 2>&1; then kdialog --title "$TITLE" --error "$MSG"
  else echo "$MSG"; fi
  exit 1
fi
if [ ! -f "$d/EndpointCheck_Linux.py" ]; then
  echo "EndpointCheck_Linux.py is missing. Keep all files from the zip in one folder."; exit 1
fi
command -v pkexec >/dev/null 2>&1 || terminal_fallback

ASK="This will run a READ-ONLY security check of this computer. It changes nothing.

Administrator permission is needed, so you will be asked for your password next. It takes about 3 to 6 minutes.

Continue?"

newest_report() { ls -t "$out"/EndpointReport_*.pdf "$out"/EndpointReport_*.html 2>/dev/null | head -1; }
before=$(newest_report)

if command -v zenity >/dev/null 2>&1; then
  zenity --question --title="$TITLE" --width=460 --ok-label="Yes, run" --cancel-label="No" --text="$ASK" || exit 0
  label=$(zenity --entry --title="$TITLE" --width=420 --text="Which system is this? (optional, for example: Reception)" 2>/dev/null)
  pkexec "$PY" "$d/EndpointCheck_Linux.py" --gui "--label=$label" 2>/dev/null | \
    zenity --progress --title="$TITLE" --width=480 --text="Starting ..." --percentage=0 --auto-close --no-cancel
  after=$(newest_report)
  if [ -n "$after" ] && [ "$after" != "$before" ]; then
    zenity --info --title="$TITLE" --width=460 --text="Finished.\n\nThe report is saved here:\n$after" 
    (xdg-open "$out" >/dev/null 2>&1 &)
  else
    zenity --error --title="$TITLE" --width=420 --text="The check did not finish. The permission may have been refused or cancelled. No report was made."
  fi
elif command -v kdialog >/dev/null 2>&1; then
  kdialog --title "$TITLE" --yesno "$ASK" || exit 0
  label=$(kdialog --title "$TITLE" --inputbox "Which system is this? (optional, for example: Reception)" "")
  kdialog --title "$TITLE" --passivepopup "The check is running. Please wait 3 to 6 minutes ..." 8 >/dev/null 2>&1
  pkexec "$PY" "$d/EndpointCheck_Linux.py" --gui "--label=$label" >/dev/null 2>&1
  after=$(newest_report)
  if [ -n "$after" ] && [ "$after" != "$before" ]; then
    kdialog --title "$TITLE" --msgbox "Finished. The report is saved here:\n$after"
    (xdg-open "$out" >/dev/null 2>&1 &)
  else
    kdialog --title "$TITLE" --error "The check did not finish. The permission may have been refused. No report was made."
  fi
else
  terminal_fallback
fi
