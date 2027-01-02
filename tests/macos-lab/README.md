# macOS lab

Run root-only macOS tests from a machine with no sudo: install the agent, run `installer/macos/test-install.sh`, kill the agent, read its daemon state, sleep and wake. A root helper on the Mac runs a fixed list of verbs. An ssh key that reaches only that helper calls them.

After setup the ssh user can run the helper as root with no password and no key. `test-install`, `install` and `uninstall` run scripts that user can write, so any process running as them can get root, and so can anyone with the lab key. Run setup only on a disposable Mac or a VM, NEVER on a Mac you work from.

- `helper.sh` is the root helper, installed as `/usr/local/libexec/hyperi-agent-lab`.
- `setup.sh` installs the helper, a sudoers drop-in for it and the forced-command key line. `--remove` undoes all three.
- `mac-lab.sh` runs the verbs. It and `vm.sh` load the connection settings from `lab-env.sh`.
- `host-setup.sh` and `vm.sh` install tart on a Mac and run a macOS VM on it.
- `test-helper.sh` checks that the helper accepts only its verbs. It needs no Mac and no root.
- `triggers.py` writes a script that sets off each macOS rule in [tests/triggers/macos.json](../triggers/macos.json) and looks for it in the Mac's log. Run the script as root in a VM and delete the VM after it. It exits 1 if a rule doesn't show.

`mac-lab.sh` copies files over your normal ssh login and runs the root helper with the lab key. Either login can get root in the lab.

```mermaid
flowchart LR
    accTitle: L4 Detail -- macOS lab logins
    accDescr: Your machine reaches the lab two ways. The normal login copies files into the staged folder. The lab key runs the root helper, which acts on the agent.

    machine["Your machine"]
    login["Normal login"]
    key["Lab key"]

    subgraph lab["Lab: a VM or the Mac"]
        staged[("Staged files")]
        helper["Root helper"]
        agent["Agent"]
    end

    machine --> login
    machine --> key
    login -->|files| staged
    key -->|root verbs| helper
    helper --> agent

    classDef default fill:#F8FAFC,stroke:#64748B,stroke-width:1px,color:#0F172A
    classDef store fill:#DDF3EC,stroke:#00785A,stroke-width:1px,color:#0B3327
    classDef group fill:none,stroke:#64748B,stroke-width:1px,stroke-dasharray:2 4
    class staged store
    class lab group
```

*Figure 1. L4 Detail -- macOS lab logins. For a VM, both ways go through the host Mac's normal login: files by `tart exec`, the lab key's ssh by a proxy.* Up: [L3 Components -- hyperi-agent](../../docs/architecture.md).

## Settings

Set these in the environment, or as `KEY=value` lines in `.hyperi-ai/lab/mac.conf` in the main checkout. `HYPERI_AGENT_MAC_CONF` names a different file:

- `HYPERI_AGENT_MAC_HOST` and `HYPERI_AGENT_MAC_HOST_USER`: the Mac and its normal ssh login, which must work without a password prompt.
- `HYPERI_AGENT_MAC_VM_NAME` and `HYPERI_AGENT_MAC_VM_USER`: a tart VM on that Mac. Leave both out and the Mac itself is the lab.
- `HYPERI_AGENT_MAC_KEY`: the forced-command key as an absolute path, default `$HOME/.ssh/hyperi-agent-mac-lab`.

`vm.sh` also reads `HYPERI_AGENT_MAC_VM_IMAGE`, `HYPERI_AGENT_MAC_VM_CPU`, `HYPERI_AGENT_MAC_VM_MEMORY_MB` and `HYPERI_AGENT_MAC_VM_DISK_GB`, from the environment alone.

## Use

For a tart VM, run `sh host-setup.sh` once on the Apple silicon host Mac as its user. Run the rest from this folder on your own machine:

- `sh vm.sh up` clones the image if the VM is missing, sizes it, boots it and waits for it. The first run returns while the clone downloads. Run it again once the clone finishes.
- `sh mac-lab.sh setup` makes the key, pins the VM's host key and runs `setup.sh` inside the VM. It needs passwordless sudo there and stops if the VM user doesn't have it.
- `sh vm.sh down` stops the VM and `sh vm.sh destroy` deletes it.
- The disk is sparse on the host. `vm.sh up` grows a stopped VM's disk to 64 GB, or the size set, and never shrinks it. The guest needs `diskutil apfs resizeContainer` to use the space.

For a Mac without a VM, `sh mac-lab.sh setup` uploads `setup.sh` and `helper.sh`, then prints a sudo command. Run it on the Mac from the `HYPERI_AGENT_MAC_HOST_USER` login. Remote Login must be on.

Both setups take the same verbs:

- `mac-lab.sh stage <repo> <dist> [agent.yaml]` copies the repo's `installer/`, the folder holding `hyperi-agent-macos-aarch64.tar.gz` and an optional config to `~/hyperi-agent-lab` in the lab.
- `unstage` deletes that folder, `setup.sh` included, and every root verb then fails until the next `stage`. To take the lab off a Mac, run `sudo sh ~/hyperi-agent-lab/setup/setup.sh --remove` there first.
- `test-install`, `install` and `uninstall` run the staged scripts. `config` copies the staged `agent.yaml` to the agent's config path.
- `status` prints `launchctl print system/io.hyperi.agent`. `logs [N]` tails the agent log (N up to 1000, default 50).
- `hup` and `kill` signal the agent's pid from launchctl.
- `sleep-wake SECONDS` schedules a wake 30 to 600 s out and sleeps the lab Mac or VM.
- `ping` runs `uname` and `id`. It, `stage` and `unstage` use the Mac's normal ssh login and reach a VM through `tart exec`, never the lab key.

An unknown verb exits 2.
