<!-- Written from rules/profiles/ by scripts/profiles.py. Don't edit it here. -->

# Profile names

Every name `profiles` takes. `leave_out` takes the overlays and services. How they add up is in [profiles](../profiles.md).

## Levels

Each has all of the one before it.

| Level | For |
|---|---|
| `low` | Every host. The security changes made on it |
| `medium` | The default. Adds what people did as an administrator |
| `high` | Sensitive hosts. Adds what each person ran |

## Overlays

The OSes where the agent or an endpoint integration uses the name. `connections`, `dns-lookups` and `compliance` add nothing to the agent. `developer` adds one Event Log list to it on Windows.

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

What the agent reads of each. `events` is an Event Log list in the default collection. `logs` is what its service definition reads: log files, the journal or an Event Log channel. `container logs` need `discover.containers: true`, or their definition named in `discover.services`. That is the service's own name, except for `etcd-pods`, `falco-pods` and `docker-snap`. A service with none is a name the endpoint integrations use. The agent has no service definitions for macOS.

<details>
<summary>Every service and what the agent reads of it</summary>

| Service | Overlays | Linux | Windows |
|---|---|---|---|
| `389-ds` | directory | logs | - |
| `ad-cs` | directory | - | logs |
| `ad-ds` | directory | - | events |
| `ad-fs` | directory | - | events, logs |
| `apache` | web | logs | - |
| `argo-cd` | container | - | - |
| `awx` | automation | - | - |
| `azure-pipelines-agent` | build | - | - |
| `bacula` | backup | - | - |
| `bind` | dns | logs | - |
| `caddy` | web, proxy | - | - |
| `calico` | container | container logs | - |
| `cilium` | container | container logs | - |
| `clickhouse` | database | - | - |
| `configuration-manager` | automation | - | - |
| `containerd` | container | logs | - |
| `coredns` | dns | container logs | - |
| `cri-o` | container | logs | - |
| `culvert` | vpn | - | - |
| `dex` | directory | - | - |
| `dhcp-server` | dhcp | - | logs |
| `dns-server` | dns | - | events, logs |
| `dnsmasq` | dns | - | - |
| `docker` | container | logs, container logs | logs, container logs |
| `dovecot` | mail | logs | - |
| `entra-connect` | directory | - | - |
| `envoy` | proxy | - | - |
| `etcd` | container | logs, container logs | - |
| `exchange` | mail | - | logs |
| `exim` | mail | logs | - |
| `falco` | container | logs, container logs | - |
| `file-server` | file | - | events |
| `flannel` | container | container logs | - |
| `freeipa` | directory | - | - |
| `freeradius` | directory | logs | - |
| `gitea` | automation | - | - |
| `github-runner` | build | - | - |
| `gitlab` | automation | - | - |
| `gitlab-runner` | build | - | - |
| `glauth` | directory | - | - |
| `haproxy` | proxy | logs | - |
| `harbor` | container | - | - |
| `hyper-v` | hypervisor | - | - |
| `iis` | web | - | events, logs |
| `ingress-nginx` | proxy | container logs | - |
| `isc-dhcpd` | dhcp | - | - |
| `jenkins` | automation | - | - |
| `k3s` | container | logs | - |
| `kafka` | messaging | - | - |
| `kea` | dhcp | - | - |
| `keepalived` | proxy | logs | - |
| `keycloak` | directory | - | - |
| `knot` | dns | - | - |
| `krb5-kdc` | directory | logs | - |
| `kube-control-plane` | container | logs, container logs | - |
| `kube-proxy` | container | container logs | - |
| `kubelet` | container | logs | - |
| `libvirt` | hypervisor | - | - |
| `lighttpd` | web | logs | - |
| `minio` | file | - | - |
| `mongodb` | database | - | - |
| `mssql` | database | - | events, logs |
| `mysql` | database | logs | - |
| `nats` | messaging | - | - |
| `nfs` | file | - | - |
| `nginx` | web, proxy | logs | - |
| `node` | web | - | - |
| `nps` | vpn | - | events, logs |
| `nsd` | dns | - | - |
| `openbao` | secrets | - | - |
| `openldap` | directory | logs | - |
| `openvpn` | vpn | logs | - |
| `oracle` | database | - | - |
| `php-fpm` | web | logs | - |
| `podman` | container | - | - |
| `postfix` | mail | logs | - |
| `postgresql` | database | logs | - |
| `powerdns` | dns | - | - |
| `proftpd` | file | logs | - |
| `proxmox-backup` | backup | - | - |
| `proxmox-ve` | hypervisor | - | - |
| `puppet` | automation | - | - |
| `rabbitmq` | messaging | - | - |
| `rancher` | container | container logs | - |
| `rd-gateway` | jump | - | events |
| `redis` | database | logs | - |
| `redpanda` | messaging | - | - |
| `restic` | backup | - | - |
| `rke2` | container | logs | - |
| `rras` | vpn | - | events |
| `salt` | automation | - | - |
| `samba` | file | logs | - |
| `samba-ad` | directory | - | - |
| `squid` | proxy | logs | - |
| `sshd` | jump | - | events |
| `strongswan` | vpn | - | - |
| `tailscale` | vpn | - | - |
| `tetragon` | container | logs | - |
| `tomcat` | web | logs | - |
| `traefik` | proxy | container logs | - |
| `unbound` | dns | - | - |
| `valkey` | database | logs | - |
| `varnish` | proxy | - | - |
| `vault` | secrets | - | - |
| `veeam` | backup | - | - |
| `vsftpd` | file | logs | - |
| `windows-backup` | backup | - | - |
| `wireguard` | vpn | - | - |
| `wsus` | automation | - | - |
| `zimbra` | mail | - | - |

</details>
