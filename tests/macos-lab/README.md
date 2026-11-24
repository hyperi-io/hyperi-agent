# macOS lab

Root-only macOS tests (install the agent, run `installer/macos/test-install.sh`, kill it, read its daemon state, sleep and wake) from a machine with no sudo. A root helper on the Mac runs a fixed list of verbs, and an ssh key that can only reach that helper calls them.

The risk is plain. `install` and `test-install` run the staged scripts as root, so the key is as strong as root on that Mac. Run setup only on a disposable Mac or a VM, NEVER on a Mac you work from.

- `helper.sh` is the root helper, installed as `/usr/local/libexec/hyperi-agent-lab`.
- `setup.sh` installs the helper, a sudoers drop-in for it and the forced-command key line. `--remove` undoes all three.
- `mac-lab.sh` is the verb runner, and `lab-env.sh` is where it and `vm.sh` read their settings.
- `host-setup.sh` and `vm.sh` install tart on a Mac and run a macOS VM on it.
- `test-helper.sh` checks that the helper accepts only its verbs. It needs no Mac and no root.

## Settings

Environment variables, or `KEY=value` lines in `.hyperi-ai/lab/mac.conf` beside the main checkout (or the file `HYPERI_AGENT_MAC_CONF` names):

- `HYPERI_AGENT_MAC_HOST` and `HYPERI_AGENT_MAC_HOST_USER`: the Mac and its normal ssh login.
- `HYPERI_AGENT_MAC_VM_NAME` and `HYPERI_AGENT_MAC_VM_USER`: a tart VM on that Mac. Leave both out and the Mac itself is the lab.
- `HYPERI_AGENT_MAC_KEY`: the forced-command key, default `~/.ssh/hyperi-agent-mac-lab`.

## Use

For a tart VM, run `sh host-setup.sh` once on the host Mac as its user. Then:

- `sh vm.sh up` clones the image if the VM is missing, sizes it, boots it and waits for it. The first run returns while the clone downloads, so run it again after.
- `sh mac-lab.sh setup` makes the key, pins the VM's host key and runs `setup.sh` inside the VM. It needs passwordless sudo there and stops if the VM user doesn't have it.
- `sh vm.sh down` stops the VM and `sh vm.sh destroy` deletes it.
- The disk is sparse on the host and grows to 64 GB at most. The guest needs `diskutil apfs resizeContainer` to use the space.

For a Mac without a VM, `sh mac-lab.sh setup` uploads `setup.sh` and prints the one sudo command the Mac's owner runs. Remote Login must be on.

The verbs, the same either way:

- `mac-lab.sh stage <repo> <dist> [agent.yaml]` sends `installer/` from the repo, the folder holding `hyperi-agent-macos-<arch>.tar.gz` and an optional config to `~/hyperi-agent-lab` in the lab. `unstage` deletes that folder.
- `test-install`, `install` and `uninstall` run the staged scripts. `config` copies the staged `agent.yaml` to the agent's config path.
- `status` prints `launchctl print system/io.hyperi.agent`, and `logs [N]` tails the agent log (N up to 1000, default 50).
- `hup` and `kill` signal the agent's pid from launchctl.
- `sleep-wake SECONDS` schedules a wake 30 to 600 s out and sleeps the lab Mac or VM.
- `ping` runs `uname` and `id` through the normal login.

Anything else exits 2.
