# Rayman Arena multiplayer: verified findings

Updated: 2026-12-10

This is the working reference for the direct-IP patch. It records facts confirmed in the patch source, the decompiled executable, and the supplied host capture. Interpretations and items that still need a live test are marked separately.

## Game and patch architecture

- `R_Arena.exe.c` is a Hex-Rays decompilation of the game executable, not the original game source. Names and types inferred by the decompiler can be wrong.
- The decompiled C listing and IDA database are retained outside the source repository and game runtime files in [`dev/analysis_archive/R_Arena.exe.c`](../analysis_archive/R_Arena.exe.c) and [`dev/analysis_archive/R_Arena.exe.i64`](../analysis_archive/R_Arena.exe.i64).
- The four installed executable variants inspected are 32-bit PE files with image base `0x00400000`. Their bytes match at the two adapter-selection hook sites used by the upstream ASI patch.
- The original patch changes which local IPv4 adapter the game advertises. Direct-IP support is added by intercepting Winsock imports (`sendto`, `recvfrom`, `connect`, and related calls); it reuses the game's session format and does not replace the game protocol.
- The game's LAN-discovery socket uses UDP `41000` (`sub_4B563E`, decompilation near line 176171). The game configuration reads `UDPPort`; its fallback is `-1`, meaning automatic port allocation.
- The game reads `PlayerStartPort` with fallback `41500` (decompilation near line 339395). The patch's current direct-IP path uses TCP `41500` for the lobby connection, UDP `41501` on the host gameplay receive path, and presents UDP `41504` as the client's gameplay endpoint to the host game code.
- The patch translates gameplay UDP endpoints using observed packets. The three ports above are verified in this patch's path; they are not proof that every game mode or executable uses only those ports.
- The installed Discord runtime previously differed from the x86 SDK used to build the patch. A crash dump placed the fault in the Discord activity path. The build script installs the matching SDK runtime and keeps `.original` and `.previous` backups.

## Direct-IP configuration and router ports

The config file is beside `R_Arena.exe`:

```ini
[DirectIP]
ServerIP=your-host.example.com
DiscoveryPort=41000
```

`ServerIP` accepts an IPv4 address or a hostname that resolves to IPv4. `DiscoveryPort` is the host's public UDP port; the router maps it to the game PC's UDP `41000`. It defaults to `41000`.

For the currently implemented host path, forward these to the same ports on the host PC and allow them through Windows Firewall:

| Protocol | Port | Purpose verified in this patch |
| --- | ---: | --- |
| UDP | 41000 | LAN lobby discovery, session announcements, direct-IP lobby relay |
| TCP | 41500 | Initial lobby join connection |
| UDP | 41501 | Host gameplay receive path |

The client uses a NAT-assigned public UDP port for gameplay and another observed NAT endpoint for discovery. The patch learns these from incoming datagrams; the host does not forward the client's private UDP port. The game may reserve additional ports in other phases. Static analysis found three port-reservation call sites but did not prove the full runtime range.

Port forwarding cannot accept inbound traffic through carrier-grade NAT or an upstream router that is not configured for forwarding.

## Discovery and join packet flow

The patch parses the game's LAN framing: a three-byte network-order packet length, then a string field containing the advertised IPv4 address. A later field `[s4\0`, `[s5\0`, or `[s6\0` identifies the observed lobby message kind.

1. While Join by IP is active, the client redirects the game's UDP `41000` broadcast discovery requests of kind `4` or `5` to the configured public server address and discovery port.
2. The host sees the client's embedded advertised address and its actual public source endpoint. It records a short-lived route so the game's kind-`6` session response can be sent back by unicast rather than relying on an Internet-wide broadcast.
3. On the client, a selected-host kind-`6` response has its embedded private host address replaced with the observed public source IP. This lets the game's normal TCP `41500` connect target be rewritten to the public host address.
4. On the host, gameplay packets arriving on UDP `41501` teach the patch the client's public gameplay UDP source port. The patch then rewrites the host game's outgoing packets that target the client's presented UDP `41504` endpoint to that observed public endpoint.
5. Session listings use LAN discovery UDP. A router forwarding rule opens a path to the host, but it does not make the game's subnet broadcast reach remote clients. The host must answer a direct query or send a unicast update for remote clients to see later lobby state changes.

## Latest capture: host-side evidence

Source: host log captured 2026-12-10 and retained in a local archive outside this repository. This is the host's log, so it shows what reached or left the host; it does not prove what the client application consumed.

- The host used a private LAN address; the joined client arrived through a public NAT endpoint. In that capture, the client's discovery endpoint was UDP `30640`, its gameplay endpoint UDP `30638`, and its TCP lobby connection used public port `30637`.
- Host log sequence `571`, `674`, and `776` records 177-byte kind-`6` session announcements sent to the host LAN broadcast address on UDP `41000`. The payload contains `Start=1|` and repeats about every ten seconds.
- The host continued to receive 25-byte gameplay UDP datagrams on local UDP `41501` from the client's observed gameplay endpoint. This confirms gameplay traffic reaches the host; the hex payload was not decoded into a readiness or start command.
- Sequence `784` records TCP EOF from the remote lobby connection. Immediately after, sequence `787` shows a fresh client discovery request from its observed UDP `30640` endpoint; sequence `789` shows the host sending a kind-`6` response from UDP `41000` back to that endpoint.
- The separate discovery and gameplay public ports (`30640` and `30638`) are why the host route must store both. Reusing the gameplay port for a lobby update would address the wrong socket.
- This evidence supports a likely missing remote lobby update: the host's `Start=1` messages were broadcast only to its LAN, while a later client query did receive a unicast session response. It does not by itself prove that the absent update is the only reason the client remains on “Loading”.
- Repeated identical `udp rx` log entries can be one packet observed twice: the game calls `recvfrom` with `MSG_PEEK` and then consumes it. The decompiled wrapper shows both calls around lines 183942–184018.

## Decompiled peer-message findings

These are internal game lobby/peer events, not the ASCII lobby discovery kinds `4`, `5`, and `6` above. The decompilation shows these code paths:

| Internal event | What the decompiled code does |
| ---: | --- |
| 239 | Copies per-player metadata from the game state into an event payload. |
| 240 | Sends two clock/timing values for a player. |
| 241 | Sends a player identifier; also used when the current master changes or disconnects. |
| 242 | Emitted when a player leaves. |
| 243 | Emitted when a player joins and carries player identity/metadata. |
| 249 | Sends a player identifier with two roster/count values. |

The receive dispatcher `sub_589F10` routes internal byte values `0xEE`, `0xEF`, `0xF0`, `0xF4`, `0xF5`, `0xF6`, `0xF7`, `0xF8`, and `0xFA` to field or object handlers. The code shows the data types being copied or stored, but the original semantic names for most fields are unavailable. A separate command-name table contains `BEGINGAME` (`0x28`) and `STARTGAME` (`0x63`); finding those names in a table does not establish that either is sent over the host/client path in this capture.

The executable also contains generic legacy names such as `LB_GAMESTART`, `LB_MATCHSTART`, `LB_GAMEREADY`, `LB_GAMECONNECTED`, and `LB_GAMESTARTED`. These are enum/string mappings in the binary, not evidence that the game uses an Internet lobby service for this LAN/direct-IP session. No decoded start command has yet been identified in the captured 25-byte gameplay datagrams or the TCP stream.

## Current source change

The patch now records the public discovery source port separately from the gameplay port. When the host sends a valid kind-`6` LAN session announcement containing the `Start=1` field, it snapshots active routes with both learned ports and sends a unicast copy from the host's UDP `41000` socket to each distinct public discovery endpoint. The original LAN broadcast remains unchanged. Host logs include the candidate count and each relay result.

## Successful direct-IP match

On 2026-12-10 the user confirmed that both players reached gameplay. The newest available `rayman-network.log` is the host log; it confirms the relay and ongoing gameplay traffic:

- Relay entries `seq=166`, `2095`, `5144`, and `8185` sent kind-`6` `Start=1` announcements to the client's observed public discovery endpoint (UDP `30891` in that run). Each reports `candidates=1`, `bytes=178`, `result=178`, and `wsa=0`.
- The host accepted the remote TCP lobby connection on local port `41500` (`seq=80`). Its public source port was `30892`.
- The host learned the gameplay route from UDP packets arriving at local `41501` from the client's observed gameplay endpoint (UDP `30893` in that run; `seq=93`), then continued matching traffic through `10:50:01Z`.
- In this run the public discovery and gameplay ports were `30891` and `30893`, respectively. They are NAT-assigned and can differ between sessions; the host must retain them separately.

The host log proves that Winsock accepted the unicast relay and that gameplay packets continued over the learned route. The user's successful match confirms the end-to-end result. The host log does not independently show what the client application consumed. The full capture and DirectSound diagnostic log are retained in a local archive outside the game launch folder and are not included in this repository. The patch recreates `rayman-network.log` in the game folder on the next launch.

## Still unknown

- The full set and allocation rules for game UDP ports across all builds, modes, and player counts.
- The exact semantic names and gameplay effect of most internal message fields in the decompilation.
