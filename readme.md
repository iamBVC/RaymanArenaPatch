This patch allows you to choose a network adapter at startup, like hamachi, for Rayman Arena to use in LAN mode.
The LAN init code in the game is not very good, which is why it has problems with multiple adapters, or adapters with adaper IP addresses in ranges it doesn't expect.
The patch NOPs out most of a couple of routines, and hardcodes into them the network adapter information selected.

It also adds basic discord rich presence support, showing you are playing rayman m/arena.

Copy the discord sdk into a directory named discord in the root of this repo.

In the visual studio native tools command prompt (or similar environment):

For a one-click release build and install from the game folder, run [`build_and_update.bat`](../../build_and_update.bat). It requires the game to be closed, builds for x86, preserves the original ASI and Discord SDK runtime in `scripts/*.original`, and saves the currently installed versions as `scripts/*.previous` before updating. It installs the SDK runtime shipped with the source headers so the compiled patch and runtime use matching SDK versions.

Debug
cl.exe /std:c++17 /EHsc /Zi /LD discord/cpp/*.cpp direct_ip_join.cpp patch.cpp /I"discord\cpp" /link /OUT:arenapatch.asi user32.lib gdi32.lib IPHLPAPI.lib Ws2_32.lib discord/lib/x86/discord_game_sdk.dll.lib

Release
cl.exe /std:c++17 /EHsc /LD discord/cpp/*.cpp direct_ip_join.cpp patch.cpp /I"discord\cpp" /link /OUT:arenapatch.asi user32.lib gdi32.lib IPHLPAPI.lib Ws2_32.lib discord/lib/x86/discord_game_sdk.dll.lib

Use [Ultimate Asi Loader](https://github.com/ThirteenAG/Ultimate-ASI-Loader), with rayman arena and put arenapatch.asi into the plugins directory.

You may want to rename dinput8.dll from the asi loader to one of the other supported dll names.
The controller patch for arena on the pcwiki replaces dinput8.dll

## Direct-IP multiplayer

Both players need this patch. With a valid server configured below, open the LAN browser to look for that host automatically. While the game is focused, you can also press **Ctrl+Alt+J** to select a different host or choose **Use LAN** for the rest of the session. Select the session in the normal game list when it appears.

Set the default connection values in `arenaPatchDirectIp.ini` beside `R_Arena.exe`:

```ini
[DirectIP]
ServerIP=
DiscoveryPort=41000
```

Enter the host's public IPv4 address or a DNS name such as `your-host.example.com` after `ServerIP=` and restart the game to apply changes for automatic discovery. You can also enter the name in the join dialog to resolve it again during the session. The name must resolve to an IPv4 address. Leave `ServerIP` blank to start with normal LAN discovery. `DiscoveryPort` is the external UDP port forwarded to the host's internal UDP port 41000 and defaults to 41000 when omitted. The old `ServerPort` key is ignored because it targeted a different game socket. The build script creates the file from the default template if missing and preserves an existing config.

On the host, forward **UDP 41000** for lobby discovery and session updates, **TCP 41500** for the initial Join connection, and **UDP 41501** for the host gameplay receive path. Forward each to the same port on the game PC. Run `allow_rayman_lobby_firewall.bat` as administrator to allow these ports for `R_Arena.exe` on the Private profile. This setup was confirmed in a successful direct-IP match on 2026-12-10.

The patch writes `rayman-network.log` beside the game executable automatically. It records IPv4 socket binds and TCP connection attempts, TCP 41500 state changes, and TCP/UDP send and receive events across ports. Packet entries include a hex prefix of at most 512 bytes; full contents are not recorded for larger packets. Logs start fresh with each game launch and stop at about 8 MB. Host logs also record direct lobby relay attempts (`lobby relay kind=6 start=1`) with the target endpoint and send result. Use the same patch build on the host and client, then save both logs from the same attempt before restarting either game.

These three ports are verified for the tested direct-IP path. Static inspection found three game port-reservation call sites, and the allocator can advance when a requested port is already reserved, so the complete runtime port range for every mode is not established. Router forwarding cannot overcome carrier-grade NAT or another upstream NAT that blocks inbound traffic.
