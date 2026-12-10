ENDPOINT CHECK  -  Windows and Linux
====================================
One ZIP, two systems. Use only on systems you are allowed to assess. The check only READS, it changes nothing.

FILES
  Run_EndpointCheck.bat      Windows: double-click this.
  Run_EndpointCheck.desktop  Linux desktop: double-click this.
  EndpointCheck.ps1, EndpointCheck_Legacy.ps1   used by the Windows launcher (do not delete)
  linux\ folder              used by the Linux launcher (do not delete)
  README.txt                 this file

----------------------------------------------------------------
WINDOWS
----------------------------------------------------------------
Double-click Run_EndpointCheck.bat and click Yes on the Windows permission (UAC) question.
(Windows details: see the settings at the top of EndpointCheck.ps1.)

----------------------------------------------------------------
LINUX  (Ubuntu, Debian, Kali, Mint, RHEL, CentOS, Rocky, Alma, Fedora ...)
----------------------------------------------------------------
A) Desktop with a screen  -  double-click way
   1. Extract the ZIP (right-click > Extract Here). Keep all files together.
   2. Double-click Run_EndpointCheck.desktop
      First time only the desktop asks you to trust the file: choose "Trust and Launch" / "Launch Anyway" /
      "Allow Launching" (right-click the file if no question appears). If it has no run permission after
      extracting: right-click > Properties > Permissions > tick "Allow executing as program".
   3. Click Yes, type the administrator password, type a system name (optional, for example Reception).
   4. Wait 3 to 6 minutes (progress bar). A "Finished" message shows and the folder opens.
   Needs zenity (Ubuntu, Mint, Fedora, Kali have it) or kdialog (KDE). Without them a terminal window opens instead.
   Linux always needs the administrator PASSWORD for root rights (Windows UAC "Yes" has no password for admins).

B) Server or terminal  -  command way
   Open a terminal in this folder and type:
        sh linux/Run_EndpointCheck.sh
   (or:  bash Run_EndpointCheck.bat    or:  sudo python3 linux/EndpointCheck_Linux.py)
   Type the sudo password when asked. Over SSH use:  ssh -t user@host

OUTPUT (saved in the same folder as Run_EndpointCheck.desktop)
   EndpointReport_<name>_<host>_<date>.pdf    made automatically if Chrome, Chromium or Edge is installed
   EndpointReport_<name>_<host>_<date>.html   always saved. If no PDF was made, copy it to any PC, open it in
                                              Chrome/Edge, press Ctrl+P and choose Save as PDF.

NEEDS: Python 3.6 or newer (already on almost every Linux) and root (sudo).
SETTINGS (optional): top of linux/EndpointCheck_Linux.py, open it in any text editor:
   APPROVED_ADMINS, APPROVED_SOFTWARE, APPROVED_SHARES, APPROVED_REMOTE_TOOLS, REQUIRE_USB_BLOCKED, CHECK_ONLINE,
   PROXY_ALLOWED, CLIENT_NAME, PREPARED_BY, SHOW_LOGO, CLASSIFICATION, DEVICE_PREFIX
   A logo.png next to Run_EndpointCheck.desktop replaces the built-in logo.

The Linux check runs 66 read-only checks (updates, antivirus/EDR, disk encryption, accounts and sudo, password policy,
firewall and open ports, SSH, shares, remote tools, startup and cron, logging, web server, signs of compromise,
SUID and permissions, saved passwords and more). Same report format: Critical / High / Medium / Low with proof (PoC).
A check that cannot be proven (for example inside a container) is listed as NOT CHECKED, never as an issue.
