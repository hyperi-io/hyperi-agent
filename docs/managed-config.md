# Managed config

Group Policy on Windows and managed preferences on macOS can set any key an agent.yaml can, so a fleet is configured from the tools that already run it. With no agent.yaml at all, the agent starts from policy alone, as long as policy sets a sink.

| Layer | Wins over |
|---|---|
| Environment (`HYPERI_AGENT__SINK__TYPE` and the like) | policy and the file |
| Policy: `HKLM\SOFTWARE\Policies\HyperI\Agent`, or the `io.hyperi.agent` managed preferences | the file |
| `agent.yaml` | defaults |

## Group Policy

The policy templates are `hyperi-agent.admx` and `en-US\hyperi-agent.adml`, published with each release in the `policy\admx` folder beside the MSI. Copy them into the domain's Central Store, `\\<domain>\SYSVOL\<domain>\Policies\PolicyDefinitions`, the .adml into its `en-US` folder. The settings then sit under Computer Configuration, Administrative Templates, HyperI Agent.

Each config section is a key and each setting a value: `sink.type` is the value `type` under `HKLM\SOFTWARE\Policies\HyperI\Agent\sink`, and `sources` is the value `sources` under the root key. A number is a DWORD. A list or a section is text read as an environment variable's value is, such as `[{url=https://intake.example.com/v1/events}]` for `sink.endpoints`.

Every domain user can read Group Policy, so the agent rejects any key there whose name ends in `password`, `passwd`, `secret`, `token`, `api_key`, `apikey`, `private_key`, `credential` or `credentials`. The check goes by key name, so a credential in a URL's user info (`https://user:pass@host` in `sink.endpoints` or `sink.proxy`) or in a header value such as `sink.headers.authorization` gets through. Keep those out of policy. Policy names the file instead, through `token_file` or `password_file`, and the file sits where the agent's service account alone can read it.

Check a host after `gpupdate /target:computer`:

```powershell
& 'C:\Program Files\HyperI\Agent\hyperi-agent.exe' validate --explain
```

Each key policy set prints as `config: sink.type from Group Policy (HKLM\SOFTWARE\Policies\HyperI\Agent)`, and a key the environment set says so instead. The running agent reads policy at start and on a config reload, so restart the HyperI Agent service, or send it a parameter change with `sc.exe control HyperIAgent paramchange`.

Unlinking or deleting the GPO and running `gpupdate` removes the key, and the next reload falls back to agent.yaml. The MSI starts the service on an install with no agent.yaml only when policy already sets `sink.type`.

## Jamf and macOS

`io.hyperi.agent.json`, in the release's `policy/jamf` folder, is Jamf Pro's custom schema for the same settings, and `io.hyperi.agent.example.mobileconfig` is a profile to start from. Deployed as a configuration profile, the payload lands in `/Library/Managed Preferences/io.hyperi.agent.plist` and `validate --explain` names its keys as managed preferences. A list or section is a plist array or dictionary rather than text.
