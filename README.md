# wakegate
Minimal SSH server that sends Wake-on-LAN magic packets. It authenticates by public key only and never offers a shell, PTY or port forwarding.
## Config
The config path comes from `WAKEGATE_CONFIG` and defaults to `/config/wakegate.toml`. `broadcast` is optional. If `host_key` does not exist, an Ed25519 key is generated on startup.
```toml
listen = "172.21.0.1:2223"
host_key = "/data/host_key"
broadcast = "255.255.255.255:9"
[devices.julian-pc]
mac = "f0:2f:74:30:18:6d"
ip = "192.168.178.30"
[keys.julian]
key = "ssh-ed25519 AAAA..."
devices = ["julian-pc"]
```
## Commands
`list` lists allowed devices, `wake <device>` sends a magic packet and `status <device>` checks TCP port 22.
```sh
ssh -p 2223 host wake julian-pc
```
## Docker
Use host networking because magic packets are broadcasts.
```sh
docker run --network host -v ./config:/config -v ./data:/data ghcr.io/404simon/wakegate:latest
```
