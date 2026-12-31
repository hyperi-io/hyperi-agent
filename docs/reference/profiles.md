<!-- Written from rules/profiles/ by scripts/profiles.py. Don't edit it here. -->

# Profile names

Every name `profiles` and `leave_out` take. How they add up is in [profiles](../profiles.md).

## Levels

Each has all of the one before it.

| Level | For |
|---|---|
| `low` | Every host: which security changes happened |
| `medium` | The default: and what people did as an administrator |
| `high` | Sensitive hosts: and what each person ran |

## Overlays

Where a name does something in at least one of the four products.

| Overlay | For | OS |
|---|---|---|
| `web` | Web servers and app runtimes | Linux, Windows |
| `proxy` | Proxies and load balancers | Linux, Windows |
| `dns` | Name servers | Linux, Windows |
| `dhcp` | DHCP servers | Linux, Windows |
| `database` | Databases | Linux, Windows |
| `messaging` | Message brokers | Linux |
| `directory` | Directory, sign-in and certificate servers | Linux, Windows |
| `mail` | Mail servers | Linux, Windows |
| `file` | File servers | Linux, Windows |
| `secrets` | Secret stores | Linux |
| `vpn` | VPN servers | Linux, Windows |
| `container` | Container hosts and Kubernetes nodes | Linux, Windows |
| `jump` | Hosts people sign in to on the way to others | Linux, Windows |
| `hypervisor` | Hosts of virtual machines | Linux, Windows |
| `backup` | Backup servers | Linux, Windows |
| `automation` | Source control, build and configuration servers | Linux, Windows |
| `build` | Build runners | Linux, Windows |
| `developer` | A machine somebody writes software on | Linux, Windows, macOS |
| `connections` | Hosts with no flow logs and room to spare | Linux, Windows |
| `dns-lookups` | Hosts where every name looked up is wanted | Windows |
| `compliance` | The events the STIGs and CIS name | Linux, Windows |
| `tls-check` | The host's TLS settings against a profile | Linux, Windows, macOS |

## Services

What the agent reads of each: `events` is an Event Log list, `logs` its log files or journal. A service with neither is a name the endpoint integrations use.

<details>
<summary>Every service, and what the agent reads of it on each OS</summary>

| Service | Overlays | Linux | Windows | macOS |
|---|---|---|---|---|
| `389-ds` | directory | - | - | - |
| `ad-cs` | directory | - | logs | - |
| `ad-ds` | directory | - | events | - |
| `ad-fs` | directory | - | events and logs | - |
| `apache` | web | logs | - | - |
| `argo-cd` | container | - | - | - |
| `awx` | automation | - | - | - |
| `azure-pipelines-agent` | build | - | - | - |
| `bacula` | backup | - | - | - |
| `bind` | dns | logs | - | - |
| `caddy` | web, proxy | - | - | - |
| `calico` | container | logs | - | - |
| `cilium` | container | logs | - | - |
| `clickhouse` | database | - | - | - |
| `configuration-manager` | automation | - | - | - |
| `containerd` | container | logs | - | - |
| `coredns` | dns | logs | - | - |
| `cri-o` | container | logs | - | - |
| `culvert` | vpn | - | - | - |
| `dex` | directory | - | - | - |
| `dhcp-server` | dhcp | - | logs | - |
| `dns-server` | dns | - | events and logs | - |
| `dnsmasq` | dns | - | - | - |
| `docker` | container | logs | logs | - |
| `dovecot` | mail | logs | - | - |
| `entra-connect` | directory | - | - | - |
| `envoy` | proxy | - | - | - |
| `etcd` | container | logs | - | - |
| `exchange` | mail | - | logs | - |
| `exim` | mail | - | - | - |
| `falco` | container | logs | - | - |
| `file-server` | file | - | events | - |
| `flannel` | container | logs | - | - |
| `freeipa` | directory | - | - | - |
| `freeradius` | directory | - | - | - |
| `gitea` | automation | - | - | - |
| `github-runner` | build | - | - | - |
| `gitlab` | automation | - | - | - |
| `gitlab-runner` | build | - | - | - |
| `glauth` | directory | - | - | - |
| `haproxy` | proxy | logs | - | - |
| `harbor` | container | - | - | - |
| `hyper-v` | hypervisor | - | - | - |
| `iis` | web | - | events and logs | - |
| `ingress-nginx` | proxy | logs | - | - |
| `isc-dhcpd` | dhcp | - | - | - |
| `jenkins` | automation | - | - | - |
| `k3s` | container | logs | - | - |
| `kafka` | messaging | - | - | - |
| `kea` | dhcp | - | - | - |
| `keepalived` | proxy | logs | - | - |
| `keycloak` | directory | - | - | - |
| `knot` | dns | - | - | - |
| `krb5-kdc` | directory | - | - | - |
| `kube-control-plane` | container | logs | - | - |
| `kube-proxy` | container | logs | - | - |
| `kubelet` | container | logs | - | - |
| `libvirt` | hypervisor | - | - | - |
| `minio` | file | - | - | - |
| `mongodb` | database | - | - | - |
| `mssql` | database | - | events and logs | - |
| `mysql` | database | logs | - | - |
| `nats` | messaging | - | - | - |
| `nfs` | file | - | - | - |
| `nginx` | web, proxy | logs | - | - |
| `node` | web | - | - | - |
| `nps` | vpn | - | events and logs | - |
| `nsd` | dns | - | - | - |
| `openbao` | secrets | - | - | - |
| `openldap` | directory | logs | - | - |
| `openvpn` | vpn | - | - | - |
| `oracle` | database | - | - | - |
| `php-fpm` | web | - | - | - |
| `podman` | container | - | - | - |
| `postfix` | mail | logs | - | - |
| `postgresql` | database | logs | - | - |
| `powerdns` | dns | - | - | - |
| `proftpd` | file | - | - | - |
| `proxmox-backup` | backup | - | - | - |
| `proxmox-ve` | hypervisor | - | - | - |
| `puppet` | automation | - | - | - |
| `rabbitmq` | messaging | - | - | - |
| `rancher` | container | logs | - | - |
| `rd-gateway` | jump | - | events | - |
| `redis` | database | - | - | - |
| `redpanda` | messaging | - | - | - |
| `restic` | backup | - | - | - |
| `rke2` | container | logs | - | - |
| `rras` | vpn | - | events | - |
| `salt` | automation | - | - | - |
| `samba` | file | logs | - | - |
| `samba-ad` | directory | - | - | - |
| `squid` | proxy | logs | - | - |
| `sshd` | jump | - | events | - |
| `strongswan` | vpn | - | - | - |
| `tailscale` | vpn | - | - | - |
| `tetragon` | container | logs | - | - |
| `tomcat` | web | - | - | - |
| `traefik` | proxy | logs | - | - |
| `unbound` | dns | - | - | - |
| `valkey` | database | - | - | - |
| `varnish` | proxy | - | - | - |
| `vault` | secrets | - | - | - |
| `veeam` | backup | - | - | - |
| `vsftpd` | file | - | - | - |
| `windows-backup` | backup | - | - | - |
| `wireguard` | vpn | - | - | - |
| `wsus` | automation | - | - | - |
| `zimbra` | mail | - | - | - |

</details>
