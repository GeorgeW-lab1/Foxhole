# WG Gate relay (Windows 10/11)

    apps -> WireGuard adapter (all internet routes) -> 127.0.0.1:47822 relay -> VPN server
                                                        forwards only while unlocked

No firewall rules are created or changed.

## Setup
1. If you ran the firewall version, run its `python wggate.py --restore` first.
2. Install WireGuard for Windows, Python 3.10+ and Chrome. Deactivate any active tunnel.
3. Load `extension` unpacked in `chrome://extensions` and copy the ID.
4. Administrator terminal, in `daemon`: `python wggate.py --init <EXTENSION_ID> C:\path\to\tunnel.conf`
   (needs `Endpoint = IP:port`, a `DNS =` line and one `AllowedIPs` line).
5. `python wggate.py`, paste the secret into the popup, choose Unlock network.

## Behaviour
- Locked or expired: the relay drops every packet, so existing connections stall too.
- Ctrl+C or closing the window: tunnel removed, which removes its routes and DNS setting.
- Crash: relay is gone, so tunnel traffic stays denied, also after a reboot.
  Recover with `python wggate.py --restore`.

## Not blocked
Routing decides where traffic goes; it cannot enforce a block. These bypass the gate, even when locked:
- Your local network (LAN routes are more specific), including a DNS server on your router.
- Programs that bind directly to the physical network adapter.
- Anyone with Administrator rights, who can change routes or remove the tunnel.

## Test
In `daemon`: `python -m unittest`
