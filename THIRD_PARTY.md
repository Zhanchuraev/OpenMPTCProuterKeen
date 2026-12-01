# Third-party components

OpenMPTCProuterKeen is an independent integration for Entware. The panel, packaging and optional SOCKS5 helper in this repository use the MIT license. The program running the tunnel is [MQVPN](https://github.com/mp0rta/mqvpn), distributed under Apache-2.0 with its upstream `NOTICE`. The build pins the release and its submodules. The source and downstream changes are identified in [engine/](engine/). The release archive includes the upstream notices and the licenses for its linked dependencies, including xquic, BoringSSL, libevent and musl.

The web UI includes local Roboto font files distributed under the SIL Open Font License ([font license](cmd/omrkeen/web/fonts/OFL.txt)). The layout is inspired by the user's TailScaleKeen project. Keenetic, Netcraze and OpenMPTCProuter are names of their respective projects or owners. This package uses the MQVPN Multipath QUIC transport and runs on top of existing KeeneticOS and Entware.
