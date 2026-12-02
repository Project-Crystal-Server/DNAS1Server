# Running DNASServer as a Linux service

## Build

Self-contained single file, so the server does not need the .NET runtime installed.
Works from Windows or Linux.

```bash
dotnet publish DNASServer.csproj -c Release -o publish/linux-x64
```

The output is `publish/linux-x64/DNASServer`, the `keys/` folder it reads at startup and the
`Data/` folder with the captured DNAS v2 replies.

## Install

There is one unit per region: `deploy/us.dnasserver.service` and `deploy/jp.dnasserver.service`.
Copy `publish/linux-x64/DNASServer`, `publish/linux-x64/keys/`, `publish/linux-x64/Data/` and the unit(s) you need to the Linux host, then:

```bash
cd <where you copied the files to>
sudo mkdir -p /opt/dnasserver
sudo cp DNASServer /opt/dnasserver/
sudo cp -r keys /opt/dnasserver/
sudo cp -r Data /opt/dnasserver/
sudo chmod 755 /opt/dnasserver/DNASServer /opt/dnasserver/keys
sudo chmod 644 /opt/dnasserver/keys/*
sudo chmod -R u=rwX,go=rX /opt/dnasserver/Data
sudo cp us.dnasserver.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now us.dnasserver
```

Use `jp.dnasserver` instead for the JP region.

## Both regions on one host

Each instance binds port 443, so each needs its own IPv4 address. Set `DNAS_BIND_IP` in each unit
(empty = all interfaces) before copying them.

On a DigitalOcean droplet, give the droplet a Reserved IP. The US instance binds the droplet's public IP,
the JP instance binds the droplet's anchor IP (traffic to the Reserved IP arrives there):

```bash
curl -s http://169.254.169.254/metadata/v1/interfaces/public/0/ipv4/address
curl -s http://169.254.169.254/metadata/v1/interfaces/public/0/anchor_ipv4/address
```

Install as above with both units, then:

```bash
sudo systemctl enable --now us.dnasserver jp.dnasserver
```

Point the US DNAS hostname at the public IP and the JP DNAS hostname at the Reserved IP.

## Operate

View Status: `systemctl status us.dnasserver`
View Log: `journalctl -u us.dnasserver -f`
Control: `systemctl start/stop/restart us.dnasserver`

Replace `us` with `jp` for the JP instance.

## Notes

- The service runs as an unprivileged dynamic user; `CAP_NET_BIND_SERVICE` in the unit is what lets it bind port 443.
- Open 443/tcp in the firewall (`sudo ufw allow 443/tcp` or the firewalld equivalent) and make sure nothing else (nginx, apache) already holds the port.
