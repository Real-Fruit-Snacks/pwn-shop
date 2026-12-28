# pwn-shop Packages, Offline Mirror, Configuration & Known Issues

Complete list of all pinned tool packages, offline `fetch.sh` instructions, build integrity guarantees, tested summary, known issues, and configuration for pwn-shop. See [guide.md](guide.md) for package internals and [tested.md](tested.md) for full test logs.

## Getting the Packages

If you use [pwn-broker](https://github.com/Real-Fruit-Snacks/pwn-broker), there is nothing to set up. Inside a box, `tool install` reads this repository's published index, downloads the zip from its release, checks its size and SHA-256 against the index, and installs it for the box:

```text
forest/dc01 > tool install certipy

  ok    python-3.13 3.13.18 installed (runtime, 34 MB)
  ok    certipy 5.1.0 installed
  run   certipy   from any terminal
```

The first Python tool brings the runtime it runs on, as here. `finish` takes the tools off again.

No network on the Kali machine when you want a tool, or you want your own copy: fill a folder while you have one.

```sh
git clone https://github.com/Real-Fruit-Snacks/pwn-shop
sh pwn-shop/fetch.sh ~/pwn-packages
```

It downloads the published index and every zip it names, checks each zip's SHA-256 against the index, and ends with the line to put in `/opt/pwn-broker/config.toml`:

```text
put this line in /opt/pwn-broker/config.toml:
tools_index = "/home/kali/pwn-packages"
```

`fetch.sh` is POSIX `sh`. It needs `curl` and `sha256sum` and no GitHub account, and it changes nothing on the machine except that folder. The folder does not update itself: run `fetch.sh` again after a new build is published.

The [guide](guide.md#getting-the-packages) has the rest, and how to [build the packages yourself](guide.md#building-the-packages-yourself).

pwn-broker keeps a Hack The Box machine in order on Kali Linux, and its `tool install` puts a tool on the machine for one box and takes it off again at `finish`. This repository is where those tools come from. I wanted my own copy of each one, pinned to a version, so that a box I come back to in six months installs the same files, and so that nothing is installed from a package name that can change under it.

## What's in it

| Package | Version | Kind | You get | Licence |
|---|---|---|---|---|
| `aadinternals` | 2025.09.30 | upload | complete PowerShell source archive | MIT |
| `ad-sweep` | 0.1.0 | kali | `ad-sweep`; build 2 installs NetExec and its runtime automatically | MIT |
| `ansible` | 2.22.1 | kali | `ansible` and eight companion commands, on `python-3.13` | GPL-3.0-or-later |
| `autorecon` | 2026.11.03 | kali | `autorecon`, on `python-3.13` | GPL-3.0 |
| `azurehound` | 3.1.6 | upload | to upload: `AzureHound.exe` | GPL-3.0 |
| `bloodhound-ce` | 1.9.1 | kali | `bloodhound-ce-python`, on `python-3.13` | MIT |
| `bloodyad` | 2.5.7 | kali | `bloodyAD`, `bloodyad`, on `python-3.13` | MIT |
| `bofhound` | 0.5.1 | kali | `bofhound`, on `python-3.13` | BSD-4-Clause |
| `cdk` | 1.5.6 | upload | to upload: `cdk`, `cdk_thin` | Apache-2.0 |
| `certipy` | 5.1.0 | kali | `certipy`, on `python-3.13` | MIT |
| `chisel` | 1.12.0 | both | `chisel`; to upload: `chisel`, `chisel.exe` | MIT |
| `coercedpotato` | 2026.07.30 | upload | to upload: `CoercedPotato_x64.exe`, `CoercedPotato_x86.exe` | MIT |
| `cred-spray` | 1.0.0 | kali | `cred-spray`, on `python-3.13`; minimal by default, `--full` for declared backends | MIT |
| `dinvoke` | 1.0.4 | upload | complete .NET dynamic invocation source archive | MIT |
| `donut` | 1.1 | both | `donut`; to upload: `donut.exe` | BSD-3-Clause |
| `evil-winrm-py` | 1.7.0 | kali | `evil-winrm-py`, `ewp`, on `python-3.13` | MIT |
| `git-dumper` | 1.0.9 | kali | `git-dumper`, on `python-3.13` | MIT |
| `gitleaks` | 8.30.1 | both | `gitleaks`; to upload: `gitleaks.exe` | MIT |
| `godpotato` | 1.20 | upload | to upload: `GodPotato-NET4.exe`, `GodPotato-NET35.exe` | Apache-2.0 |
| `gophish` | 0.12.1 | kali | `gophish` | MIT |
| `graphspy` | 2026.11.29 | kali | `graphspy`, on `python-3.13` | BSD-3-Clause |
| `hash-bait` | 1.0.1 | kali | `hash-bait` | MIT |
| `impacket` | 0.13.1 | kali | the `impacket-*` commands and `ldapdomaindump`, on `python-3.13` | Apache-2.0 with additional notices |
| `ioctlance` | 2026.06.18 | kali | `ioctlance.py`, on `python-3.13` | GPL-3.0 |
| `juicypotato` | 0.1 | upload | to upload: `JuicyPotato.exe` | GPL-3.0 |
| `jwt-tool` | 2.3.0 | kali | `jwt_tool`, on `python-3.13` | GPL-3.0 |
| `kerbrute` | 1.0.3 | kali | `kerbrute` | Apache-2.0 |
| `krbrelayx` | 2026.10.23 | kali | `krbrelayx`, `addspn.py`, `dnstool.py`, `printerbug.py`, on `python-3.13` | MIT |
| `lazagne` | 2.4.7 | upload | to upload: `LaZagne.exe` | LGPL-3.0 |
| `ligolo-ng` | 0.9.2 | both | `ligolo-proxy` (needs root); to upload: `agent`, `agent.exe` | GPL-3.0 |
| `localpotato` | 1.1 | upload | to upload: `LocalPotato.exe` | MIT |
| `microburst` | 2026.06.29 | upload | to upload: `MicroBurst.psm1` | BSD-3-Clause |
| `mimikatz` | 2.2.0-20220919 | upload | to upload: `mimikatz.exe`, `mimikatz32.exe` | CC-BY-4.0 |
| `mitm6` | 0.3.0 | kali | `mitm6` (needs root), on `python-3.13` | GPL-2.0 |
| `netexec` | 1.5.1 | kali | `nxc`, `netexec`, `nxcdb`, on `python-3.13` | BSD-2-Clause |
| `packer` | 1.16.3 | kali | `packer` | BUSL-1.1 |
| `pass-the-cert` | 2026.08.24 | kali | `passthecert.py`, on `python-3.13` | Apache-2.0 |
| `peass-ng` | 2026.11.22 | upload | to upload: `linpeas.sh`, `winPEASx64.exe`, `winPEASany.exe`, `winPEAS.bat` | GPL-2.0-or-later with additional terms |
| `penelope` | 0.21.0 | kali | `penelope`, on `python-3.13` | GPL-3.0-or-later |
| `pkinit-tools` | 2025.01.03 | kali | `gettgtpkinit.py`, `getnthash.py`, `gets4uticket.py`, on `python-3.13` | MIT |
| `playbooks` | 2026.12.28 | notes | playbooks to read into the note window with `:Pb <name>` | CC-BY-4.0 and GPL-3.0 |
| `plink` | 0.85 | upload | to upload: `plink.exe`, `plink32.exe` | MIT |
| `powerview` | 2020.08.17 | upload | to upload: `PowerView.ps1` | BSD-3-Clause |
| `privesccheck` | 2026.10.28-1 | upload | to upload: `PrivescCheck.ps1` | BSD-3-Clause |
| `pspy` | 1.2.1 | upload | to upload: `pspy64`, `pspy32`, `pspy64s`, `pspy32s` | GPL-3.0 |
| `pulumi` | 3.281.0 | kali | `pulumi` | Apache-2.0 |
| `pypykatz` | 0.6.13 | kali | `pypykatz`, on `python-3.13` | MIT |
| `python-3.13` | 3.13.18 | runtime | nothing on PATH; the Python that the Python tools run on | PSF-2.0 and others (see its `LICENSE`) |
| `pywhisker` | 1.0.0 | kali | `pywhisker`, on `python-3.13` | GPL-3.0 |
| `report` | 0.1.3 | kali | `pwn-report`, on `python-3.13` | MIT |
| `responder` | 2026.06.10 | kali | `responder` (needs root), on `python-3.13` | GPL-3.0 |
| `roadtools` | 2026.12.18 | kali | `roadrecon`, `roadrecon-gui`, `roadtx`, on `python-3.13` | MIT |
| `roguepotato` | 1.0 | upload | to upload: `RoguePotato.exe`, `RogueOxidResolver.exe` | GPL-3.0 |
| `rubeus` | 2025.11.14 | upload | to upload: `Rubeus.exe` | BSD-3-Clause |
| `runascs` | 1.5 | upload | to upload: `RunasCs.exe`, `RunasCs_net2.exe`, `Invoke-RunasCs.ps1` | GPL-3.0 |
| `rusthound-ce` | 2.5.52 | kali | `rusthound-ce` | MIT |
| `sccmhunter` | 2.0.0 | kali | `sccmhunter`, on `python-3.13` | GPL-3.0 |
| `sharphound` | 2.18.0 | upload | to upload: `SharpHound.exe` | GPL-3.0 |
| `sharpsccm` | 2.0.14 | upload | to upload: `SharpSCCM.exe` | GPL-3.0 |
| `shell-tunnel` | 1.4.2 | both | `shell-tunnel`; to upload: `shell-tunnel`, `shell-tunnel.exe` | GPL-3.0 |
| `shhhloader` | 2024.05.08 | kali | `Shhhloader.py`, on `python-3.13`; optional MinGW backend | GPL-3.0 |
| `sliver` | 1.7.9 | kali | `sliver-server`, `sliver-client` | GPL-3.0 |
| `snaffler` | 1.0.244 | upload | to upload: `Snaffler.exe` | GPL-3.0 |
| `sshuttle` | 2.0.0 | kali | `sshuttle`, on `python-3.13` | LGPL-2.1-or-later |
| `syswhispers3` | 2023.12.23 | both | `syswhispers.py`, on `python-3.13`; complete source archive | Apache-2.0 |
| `targetedkerberoast` | 2024.12.16 | kali | `targetedKerberoast`, on `python-3.13` | GPL-3.0 |
| `telemetrysourcerer` | 0.11.0 | upload | complete ETW and callback research source archive | Apache-2.0 |
| `terraform` | 1.17.3 | kali | `terraform` | BUSL-1.1 |
| `tokentacticsv2` | 2026.09.13 | upload | complete PowerShell source archive | BSD-3-Clause |
| `trufflehog` | 3.100.2 | both | `trufflehog`; to upload: `trufflehog.exe` | GPL-3.0 |
| `uacme` | 3.7.2 | upload | complete UAC research C source archive | BSD-2-Clause |
| `wesng` | 2026.12.11 | kali | `wes`, on `python-3.13` | BSD-2-Clause |
| `winobjex64` | 2.1.1 | upload | complete Windows Object Explorer source archive | BSD-2-Clause |


Kind `kali` puts a command on the machine, `upload` puts files in a folder to carry to the target, and `both` does both. A `runtime` is never installed on its own: it comes and goes with the tools that require it. A `notes` package puts nothing on PATH and nothing to upload: it is files to read in pwn-broker's note window. The published index is schema 4, so it needs pwn-broker 0.1.14 or later; an older pwn-broker refuses it and says to upgrade. `playbooks` packages each release of [pwn-playbooks](https://github.com/Real-Fruit-Snacks/pwn-playbooks), and `report` each release of [pwn-report](https://github.com/Real-Fruit-Snacks/pwn-report), which turns a box's finished or exported archive into a private report folder.

`version` is upstream's; `build` is mine, starts at 1, and goes up each time I repackage the same upstream version. A package is named for both: `kerbrute-1.0.3-1.zip`, released under the tag `kerbrute-v1.0.3-1`.

The [guide](guide.md) has the package format, the runtime, `build.py` and CI. [CONTRIBUTING.md](../CONTRIBUTING.md) has how to add a tool.

## How a package is made

- A recipe pins each upstream file by its size and SHA-256. No tool binary is committed here.
- The build downloads the file and refuses it if either differs. Most files are upstream's own; exceptions are source-built Python wheels and Rubeus, which is compiled deterministically from its pinned official source with a fixed .NET SDK and reference assemblies.
- A Python tool's dependencies are bundled as wheels pinned by hash, and it runs on the `python-3.13` runtime package, not on Kali's own Python, which it never shadows. Git dependencies are pinned to full commits and their archives' hashes; direct references in a built wheel's metadata are rewritten to the exact bundled versions.
- Before anything is published, CI installs every package with pwn-broker's own code, then again inside the Kali image with the network off.
- A published build is never changed. A fix is a new build.

## Source code

Twenty-seven packages are under the GPL or the LGPL, `playbooks` for one command in its notes, which have whoever passes a program on say where its source is. Each of those packages names the upstream commit its files were made from, the tag that names that commit when upstream has one, and upstream's own source archive for it. The same line is in the build's release notes and in its card, beside the zip. These are the sources of the current builds:

| Package | Tag | Commit | Source archive |
|---|---|---|---|
| `ansible` | `v2.22.1` | `80598205eb5e2d462c0e84e64fb65c3241b8efa1` | <https://github.com/ansible/ansible/archive/refs/tags/v2.22.1.tar.gz> |
| `autorecon` | none | `bf40763dcc58f547680645616b1ee4155baf2e7a` | <https://github.com/Tib3rius/AutoRecon/archive/bf40763dcc58f547680645616b1ee4155baf2e7a.zip> |
| `azurehound` | `v3.1.6` | `bebffccae147d6c5ba76289a15742861bbbf2a7f` | <https://github.com/SpecterOps/AzureHound/archive/refs/tags/v3.1.6.tar.gz> |
| `ioctlance` | none | `ece7aa0def1d9b8136cddeb8a32a5b4b59698539` | <https://github.com/zeze-zeze/ioctlance/archive/ece7aa0def1d9b8136cddeb8a32a5b4b59698539.zip> |
| `juicypotato` | `v0.1` | `8a8c9d7bf0e06f50dfd2b9dc29f4c1e268c3213b` | <https://github.com/ohpe/juicy-potato/archive/refs/tags/v0.1.tar.gz> |
| `jwt-tool` | `v2.3.0` | `3bc7407cf2222d6a821dcc19c776e5a1b1cb9a9b` | <https://github.com/ticarpi/jwt_tool/archive/refs/tags/v2.3.0.tar.gz> |
| `krbrelayx` | none | `dd2294331affb46e1dfb5bd761b59fcfec8d5714` | <https://github.com/dirkjanm/krbrelayx/archive/dd2294331affb46e1dfb5bd761b59fcfec8d5714.zip> |
| `lazagne` | `v2.4.7` | `a678a971c06710b0041ee5ff8488ccef9c7ce3ed` | <https://github.com/AlessandroZ/LaZagne/archive/refs/tags/v2.4.7.tar.gz> |
| `ligolo-ng` | `v0.9.2` | `e543732f4be6dc899096ae322ae620bf010bfbfc` | <https://github.com/nicocha30/ligolo-ng/archive/refs/tags/v0.9.2.tar.gz> |
| `mitm6` | `v0.3.0` | `8e75884ab7c690d422b7da759c2f6d5426d8ef46` | <https://github.com/fox-it/mitm6/archive/refs/tags/v0.3.0.tar.gz> |
| `peass-ng` | `20261122-25957cb1` | `9b04c047c407c82b37f1f693394b2957842161fb` | <https://github.com/peass-ng/PEASS-ng/archive/refs/tags/20261122-25957cb1.tar.gz> |
| `penelope` | `v0.21.0` | `9b1cb3c86885dc45291f8475092b70041b4e14da` | <https://github.com/brightio/penelope/archive/refs/tags/v0.21.0.tar.gz> |
| `playbooks` | `v2026.12.28` | `1a489965e93cc97ce670208a9a501d11f70e987a` | <https://github.com/Real-Fruit-Snacks/pwn-playbooks/archive/refs/tags/v2026.12.28.tar.gz> |
| `pspy` | `v1.2.1` | `f9e6a1590a4312b9faa093d8dc84e19567977a6d` | <https://github.com/DominicBreuker/pspy/archive/refs/tags/v1.2.1.tar.gz> |
| `pywhisker` | `1.0.0` | `6f610982152c0e8369b2af5080e0f2a2f427422c` | <https://github.com/ShutdownRepo/pywhisker/archive/refs/tags/1.0.0.tar.gz> |
| `responder` | none | `424fbe53d6a61824e3c7685fe5f69668721b821e` | <https://github.com/lgandx/Responder/archive/424fbe53d6a61824e3c7685fe5f69668721b821e.zip> |
| `roguepotato` | `1.0` | `d6156c309107de4cb72747e2fa84ca77a9fb5808` | <https://github.com/antonioCoco/RoguePotato/archive/refs/tags/1.0.tar.gz> |
| `runascs` | `v1.5` | `a1e47b55952fadd46bf097be74a6efbcbe846c2b` | <https://github.com/antonioCoco/RunasCs/archive/refs/tags/v1.5.tar.gz> |
| `sccmhunter` | `v2.0.0` | `274ff48a1b56870d713e5bd029dcf2c1abbb71b8` | <https://github.com/garrettfoster13/sccmhunter/archive/refs/tags/v2.0.0.tar.gz> |
| `sharphound` | `v2.18.0` | `d82326c2a0ac068a87718c7ad7f214a4f0969c53` | <https://github.com/SpecterOps/SharpHound/archive/refs/tags/v2.18.0.tar.gz> |
| `sharpsccm` | `v2.0.14` | `d985c6931ee4901091ee98a7c1d80faf1b3d88a2` | <https://github.com/Mayyhem/SharpSCCM/archive/refs/tags/v2.0.14.tar.gz> |
| `shell-tunnel` | `v1.4.2` | `ef2f3095d8b1e0aea3055be1b9d6f6b3000e6090` | <https://github.com/Real-Fruit-Snacks/shell-tunnel/archive/refs/tags/v1.4.2.tar.gz> |
| `shhhloader` | none | `f5f1ed1cf004e49d6d10b5a98038213b467a7d0b` | <https://github.com/icyguider/Shhhloader/archive/f5f1ed1cf004e49d6d10b5a98038213b467a7d0b.zip> |
| `sliver` | `v1.7.9` | `6cf3ad78bdc6eed799186194e6f4e6fd662dcd8c` | <https://github.com/BishopFox/sliver/archive/refs/tags/v1.7.9.tar.gz> |
| `snaffler` | `1.0.244` | `50ed78372b2cdf6df5a61cfdf6fd49c0d575331f` | <https://github.com/SnaffCon/Snaffler/archive/refs/tags/1.0.244.tar.gz> |
| `sshuttle` | `v2.0.0` | `a25c6862ba6b51569105e3108a9caa224521f0cb` | <https://github.com/sshuttle/sshuttle/archive/refs/tags/v2.0.0.tar.gz> |
| `targetedkerberoast` | none | `ebed0790002dfae503eb5e5525a0630f131fa117` | <https://github.com/ShutdownRepo/targetedKerberoast/archive/ebed0790002dfae503eb5e5525a0630f131fa117.tar.gz> |
| `trufflehog` | `v3.100.2` | `1b6c76a75e7c73c7b84fab503cc15fe4d3b1a821` | <https://github.com/trufflesecurity/trufflehog/archive/refs/tags/v3.100.2.tar.gz> |


`autorecon`, `ioctlance`, `krbrelayx`, `responder`, `shhhloader` and `targetedkerberoast` have no upstream releases and are pinned to a commit. `penelope` and `sshuttle` are wheels from PyPI whose files are byte for byte the ones at the tag. The first build of each that names its source is `autorecon` 2026.11.03 build 2, `runascs` 1.5 build 3, `shell-tunnel` 1.4.2 build 3, `sliver` 1.7.9 build 1, `targetedkerberoast` 2024.12.16 build 4, and build 2 of the other eleven; `ansible`, `ioctlance`, `krbrelayx`, `mitm6`, `pywhisker`, `responder`, `sccmhunter` and `shhhloader` name their source from build 1. The builds published before those have no such line, and were made from the same upstream files. The [guide](guide.md#source-code) has the rule and where the line is written.

## Tested on

- The unit tests on Windows 11 with Python 3.13, and on Ubuntu 24.04 in CI under Python 3.11, 3.12, 3.13 and 3.14, with warnings treated as errors
- Every package built or downloaded by CI on Ubuntu 24.04, passed `build.py check`, and installed with pwn-broker's own code running on Python 3.12, 3.13 and 3.14, each command started once
- Every package installed inside the official Kali image (Kali 2026.3) with the container's network off, before it was published
- `kerbrute`, `ligolo-ng`, `peass-ng` and `pspy` rebuilt by CI to their published bytes, and `python-3.13` built on Windows and on Ubuntu to the same SHA-256
- `fetch.sh` against the real releases in Kali 2026.2, as a normal user with no GitHub account: every zip matched the index, and pwn-broker then installed three tools from the folder with the network off
- All six tools installed by `tool install` from the published index, by hand in Kali 2026.2 under WSL 2 as root, each command started once, and removed again by `finish`
- Three of them again there as a normal user whose `sudo` asks for a password, `sudo /opt/pwn-broker/bin/ligolo-proxy` included
- `chisel`, `godpotato` and `runascs` built in Kali 2026.2 and installed there from the built folder by a normal user: `chisel` started, the six upload files were in place, and `finish` removed all three
- `cdk`, `git-dumper`, `lazagne`, `rusthound-ce` and `snaffler` built in Kali 2026.2 and installed there from the built folder by a normal user: `rusthound-ce` and `git-dumper` started, the four upload files matched their pinned hashes, and `finish` removed all five
- `playbooks` installed from the published index in Kali 2026.2 by a normal user with pwn-broker 0.1.7: `:Pb` read a playbook into the note, and `finish` removed it
- `report` installed from a folder index of its build in Kali under WSL 2 by a normal user with pwn-broker 0.1.11: `pwn-report` built a report from the box's exported archive, and `finish` removed it with its runtime; then from the published index with pwn-broker 0.1.12, whose `finish` built the report beside the archive itself
- `ad-sweep` 0.1.0 build 1 built and checked on Windows 11, then installed and help-tested through pwn-broker 0.1.13 in Kali under WSL 2; the release asset's version and four-module listing were checked, and no domain was contacted
- `cred-spray` 1.0.0 build 1 built and checked on Windows 11, then installed and help-tested through pwn-broker on Python 3.12–3.14 and in offline Kali in run 45909175019 before publication; no credential spray or target service was tested
- The 33 recipes of 2026-11-22 built and checked in Kali under WSL 2, then installed and help-tested through pwn-broker, including a complete run in a network namespace with no network; the unit suite also passed there and on Windows 11

[docs/tested.md](tested.md) is the full record: counts, runs, commits and dates, and what has not been run.

- All nine new native packages and `playbooks` 2026.12.18 built and passed `build.py check`; the final ten-package set was installed and help-tested in Kali under WSL with networking isolated. All nine native packages rebuilt byte for byte.
- `responder`, `mitm6` and `krbrelayx` were dependency-locked, built and passed `build.py check`; all three were installed and help-tested with the published Python runtime in Kali under WSL with networking isolated. No target operation was performed.
- `ansible` and `sccmhunter` were dependency-locked, built and passed `build.py check`; all nine Ansible commands and sccmhunter started in offline Kali. No playbook, managed host or SCCM target was run.
- `pywhisker`, `pkinit-tools` and `bofhound` were dependency-locked, built and passed `build.py check`; all three tools and all three PKINITtools commands started in offline Kali. No Kerberos, LDAP or other target operation was performed.
- `roadtools` and `graphspy` were dependency-locked from official PyPI wheels; all three roadtools commands and GraphSpy started in offline Kali. TokenTacticsV2's complete PowerShell source archive was verified after offline installation. No Graph, tenant or PowerShell operation was run.
- MicroBurst's module and AADInternals' complete PowerShell source archive were verified after offline installation. `pass-the-cert` used upstream's Python implementation and its help passed in offline Kali. No LDAP, certificate or PowerShell operation was run.
- The final eight packages and the Python runtime passed offline Kali installation and startup or upload checks, followed by independent rebuild comparisons. Shhhloader, SysWhispers3, WESNG and IOCTLance answered `--help`; all five source upload archives were present. No source archive was compiled or executed and no target operation was performed.
- Build 2 of `terraform`, `packer`, `pulumi`, `gophish`, `sharpsccm`, `azurehound`, `trufflehog`, `gitleaks` and `donut` passed package checks, independent rebuild comparisons and offline Kali installation and startup or upload checks. Their upstream files and commands are unchanged.

## Known issues

- Packages are x86_64 with glibc only. From build 3 on, `certipy` and `targetedkerberoast` carry wheels for their runtime's Python 3.13 only.
- The index and the packages are not signed. The SHA-256 values in the index are the only check: they catch a corrupted or swapped zip, not who published the index.
- `kerbrute` and `pspy` publish no checksums upstream. Their pins are the SHA-256 of each file as first downloaded.
- Kali's own `ligolo-ng` package also installs a command named `ligolo-proxy`. While this package is installed a bare `ligolo-proxy` runs this one, but `sudo` does not use PATH, so `sudo ligolo-proxy` runs Kali's. Use `sudo /opt/pwn-broker/bin/ligolo-proxy`, the path `tool install` prints.
- `mimikatz` 2.2.0-20220919, from 2022, is upstream's latest release, and every antivirus product detects it. Upstream has no LICENSE file: its README gives CC BY 4.0, so `recipes/mimikatz/LICENSE` quotes that line before the licence's legal code.
- PEASS-ng's licence has terms beyond the GPL. Read `recipes/peass-ng/LICENSE` before redistributing the package.
- The first Python tool on a machine costs the runtime: a 34 MB download (mebibytes, the unit pwn-broker prints) and about 100 MB unpacked. Its OpenSSL and other libraries are as new as its build: they are fixed when I publish a new build of the runtime, not when Kali updates.
- `ad-sweep` 0.1.0 build 2 declares NetExec as an ordinary dependency: `tool install ad-sweep` installs NetExec and its runtime automatically with pwn-broker 0.1.14 or later. Its package check starts `ad-sweep --help`, which proves installation and startup, not NetExec command-line compatibility or a domain scan.
- `cred-spray` 1.0.0 build 3 bundles its Python code and dependencies and declares Nmap, NetExec, FreeRDP, ipmitool and Ruby evil-winrm as optional backends. A minimal install selects none; `tool install cred-spray --full` selects all five. Missing apt-backed providers are shown in a plan and installed only after confirmation; NetExec comes from pwn-shop. NetExec enables `--nxc`, WMI and automatic domain discovery. The package check only starts `cred-spray --help`; it does not install apt backends, scan or authenticate.
- `autorecon` bundles its Python code and dependencies, but its scans call nmap and other Kali system tools. Install those base tools separately; the package check starts the CLI but does not run a scan.
- `ansible` uses upstream's official PyPI wheel; the GitHub source ZIP stores an `ansible_release.py` symlink target as plain text and is not suitable for building the installed package. Its checks start all nine commands but run no playbook or managed host.
- `evilginx` 1.1.0 is not packaged: its Python 2-only source and legacy OpenResty 1.11.2.2/`certbot-auto` stack are not supported on the Python 3.13 runtime.
- `bofhound` uses CPython 3.13-compatible overrides for MarkupSafe, CFFI, cryptography and pyOpenSSL, and since build 2 overrides for pyasn1, Flask and Werkzeug that take in their security fixes; its source-built wheel metadata is updated to match. Its check starts the CLI but runs no LDAP conversion or target operation.
- `pkinit-tools` builds the pinned `oscrypto` commit that accepts multi-digit OpenSSL versions; the PyPI release's version regex rejected Ubuntu's OpenSSL 3.0.13. Its checks start all three commands but request no Kerberos tickets.
- `roadtools` and `graphspy` use official PyPI wheels. Their checks start the commands but run no Graph or tenant operation and do not open a browser session. `tokentacticsv2` is a complete PowerShell source archive and was not executed.
- `microburst` and `aadinternals` are PowerShell source packages and were not executed. `pass-the-cert` uses upstream's Python implementation with locked dependencies; its C# project was not built because it depends on Windows-only COM interop. Its help check runs no LDAP operation.
- `shhhloader`, `syswhispers3`, `wesng` and `ioctlance` had their installed commands started with `--help`; no payload generation, syscall generation, patch analysis or driver analysis was performed. Shhhloader's optional MinGW backend was not installed by the minimal check. IOCTLance pins `bitstring` 4.4.0 and `pycparser` 2.23 for its angr/pyvex stack.
- The UACME, DInvoke, WinObjEx64, TelemetrySourcerer and SysWhispers3 upload archives were checked for integrity and presence after offline installation. They were not compiled or executed, and no target operation was performed.
- `responder` and `mitm6` use the hash-pinned `netifaces-plus` wheel for the compatible `netifaces` module because upstream `netifaces` has no CPython 3.13 Linux wheel. Their checks, and those for `krbrelayx`, cover installation and command startup only, not live poisoning, relay or coercion.
- `evil-winrm-py` is not a drop-in replacement for Ruby Evil-WinRM: it uses `--ssl` rather than `-S` and has no `-s` or `-e` directory options. Its Kerberos extra is not bundled because `gssapi` has no compatible Python 3.13 Linux wheel and needs a native build. Kali's Ruby `evil-winrm` remains separate.
- `penelope` 0.21.0 fixes the session-archive path traversal, and `--oscp-safe` disables Meterpreter, Traitor and ngrok, but this release still starts its local MCP socket unconditionally. It is therefore a general lab/CTF package, not an OSCP-approved profile; use Kali's nc, ncat or socat for the basic OSCP shell workflow.
- `shell-tunnel` lets in any user who gives its published default password, and in listening mode it serves on every interface. Start the handler with `-N`, as the example has done since build 2: it then denies shell, exec, SFTP and local forwards, and still grants the reverse forward a callback needs. Build 1's examples left `-N` out and gave the target as `host:port`, which is read as a host name on the default port.
- PrintSpoofer, SharpEfsPotato, SweetPotato, Hot Potato, SharpGPOAbuse, SeRestoreAbuse, SeManageVolumeExploit and calebstewart's CVE-2021-1675 script have no upstream redistribution licence, and Microsoft's Sysinternals terms prohibit publishing AccessChk for others to copy. They are not redistributed here. `godpotato`, `juicypotato`, `roguepotato`, `localpotato` and `coercedpotato` are packaged; obtain AccessChk directly from Microsoft.

The rest of the list is in [docs/tested.md](tested.md#known-limits).

## Configuration

| Setting | Where | Meaning |
|---|---|---|
| `tools_index` | pwn-broker's `/opt/pwn-broker/config.toml` | Not set: this repository's published index. Or a URL, or a folder that holds `index.toml` and the zips it names |
| `PWN_SHOP_REPO` | environment, for `fetch.sh` | The repository to download from. Default `Real-Fruit-Snacks/pwn-shop` |
