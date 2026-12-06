#!/bin/sh
# Create the keylatch system user and let systemd see the new units. Enabling
# the socket is left to 'sudo keylatch setup broker', which also seals the
# device root; a package install never starts a daemon by itself.
set -e

if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers keylatch.conf || true
fi
# A broker that ran before the socket's directory was root's keeps it owned by
# its account until the next boot, which would let that account replace the
# socket.
if [ -d /run/keylatch ]; then
  chown root:root /run/keylatch || true
fi
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  systemctl daemon-reload || true
  # The sandbox helper is the keylatch binary: an upgrade must not leave the old
  # one running. The broker itself is restarted by 'keylatch broker restart'.
  systemctl try-restart keylatch-sandbox.service || true
else
  # Without systemd as the running init (OpenRC, runit, a container) the system
  # broker cannot run; keylatch works in in-user mode, which 'keylatch setup'
  # explains. The package still installs completely.
  echo "keylatch: systemd is not running, so the system broker is not available here."
  echo "keylatch: keylatch runs in in-user mode; 'keylatch setup' explains what that protects."
fi
