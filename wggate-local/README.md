# WG Gate local (Windows 10/11, 64-bit)

    apps -> Wintun adapter -> tun2socks -> 127.0.0.1:47822 proxy -> internet
                                           connects only while unlocked

No VPN server, endpoint or firewall rules. WireGuard itself is not used (Wintun is its network adapter driver).

## Setup
1. Put these in `daemon`:
   - `tun2socks-windows-amd64.exe` from https://github.com/xjasonlyu/tun2socks/releases
   - `wintun.dll` (the `amd64` one) from https://www.wintun.net
2. Disconnect any VPN. Load `extension` unpacked in `chrome://extensions` and copy the ID.
3. Administrator terminal in `daemon`: `python wggate.py --init <EXTENSION_ID>` (Python 3.10+).
4. `python wggate.py`, save the new secret in the popup, then Unlock network.

## Behaviour
- Locked or expired (900 s): connections are refused or cut, UDP is dropped.
- Ctrl+C or closing the window: adapter and routes removed.
- If the Python program is force-killed, traffic stays denied: run `python wggate.py --restore`.
- **If tun2socks stops, traffic goes out normally.**

## Limits
- Only TCP and UDP are carried. Ping does not work, even when unlocked.
- DNS is set to 1.1.1.1 on the adapter.
- The local network, and programs bound to the physical adapter, bypass the gate.
- Administrators can override it.

## Test
In `daemon`: `python -m unittest`
