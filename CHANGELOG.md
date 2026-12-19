# Changelog

## Unreleased

This repository has no versions of its own: each package is its own release. What it holds today:

**Packages.** The current tools and versions are in the table in [docs/PACKAGES.md](docs/PACKAGES.md), with the `python-3.13` runtime and notes packages. A package name may hold a dot. `record`, `asciinema`, `openvpn`, `ping` and `ip` are reserved command names, with the shells and system commands, because pwn-broker runs them itself.

**The build.** `build.py` builds a package from a recipe, with a card and a `SHA256SUMS.txt`, and writes the index. Every upstream file is refused unless its size and SHA-256 match the recipe. `check` applies pwn-broker's package rules to the recipes and the zips. `lock` resolves a Python tool's `requirements.in` into a hash-pinned `requirements.lock` for its runtime's Python series. `plan`, `compare` and `notes` are for CI. `build` refuses to write an index in which a tool requires a runtime that is not in the folder; `--skip-index` writes no index, for a tool built alone. A dependency that publishes no wheel is built from its hash-checked source archive only if the recipe lists it in `build_from_source`. A `[[wheel_source]]` also pins a Git archive's URL and hash, and `[dotnet]` builds Rubeus from official source with a fixed SDK and reference assemblies. Since 2026-11-27 it refuses three kinds of recipe it used to take and could not publish properly. A key that no rule reads, in `recipe.toml`, `manifest.toml` or one of their tables, is an error that names the key it was probably meant to be; before, a misspelt `member` put the whole archive in the package under the file's name, and a misspelt `needs_root` was dropped. A version with a `~` or two dots together is refused, because git will not take it in the tag the build is released under. And `plan --index`, which CI runs with the published index, refuses a recipe whose build would not become its tool's `latest`: versions are ordered by their leading numbers, so a tool versioned by date that moved to upstream's first numbered release would have been released and never installed.

**Runtimes and package relationships.** A package of kind `runtime` carries one Python build from python-build-standalone, byte for byte, and a Python tool names the one it requires with `requires`; its wheels fit that Python alone, and the build refuses one that does not. A runtime or a tool that only requires one is schema 2; notes are schema 3; ordinary `depends` relationships and optional `[[backend]]` declarations are schema 4; every other package is schema 1. Empty new fields are left out, so published builds without schema-4 metadata rebuild byte for byte. `python-3.13` comes from python-build-standalone release 20261110. Its `LICENSE`, written by `tools/runtime-licence.py`, holds CPython's and pip's licences, the licence files `PYTHON.json` names for CPython and the libraries it links, CPython's `Doc/license.rst` and the HACL* notice, each copied byte for byte. Missing targets and cycles of ordinary dependencies are refused with a message. A backend's `apt` name starts and ends with a letter or digit, as pwn-broker requires: to apt, a name ending in `-` means remove that package.

**The index and fetching.** One `index.toml` on the release tagged `index` names every published build. `fetch.sh` downloads it and every zip it names into a folder, checks each zip against it, and prints the `tools_index` line for `config.toml`. It needs `curl` and `sha256sum`, and no account. It reads the three table headers `build.py` writes, `[[tool]]`, `[[tool.build]]` and the `[[tool.build.backend]]` tables of a build that declares optional backends, and refuses any other. Until 2026-11-27 it knew only the first two, so from `cred-spray` 1.0.0 build 2 on it refused the published index and fetched nothing. That index is schema 4, which pwn-broker 0.1.14 and later read; an older pwn-broker says to upgrade.

**CI.** Lint, the unit tests on Python 3.11 to 3.14, and the README panel. Each package is built, or downloaded from its release and rebuilt to compare, then installed with pwn-broker's own code running on Python 3.12, 3.13 and 3.14, a tool after its runtime, and every command started once. The `kali` job installs each recipe's current build in the Kali image with the network off. On `main`, after both, it publishes a release for each new build and replaces the index. A recipe that changes without its `build` going up fails, unless an upstream file can no longer be fetched or matched, which is a warning. pwn-broker is checked out without a key; the repository holds no secrets. From 2026-11-27 a publish that stops half way no longer blocks the ones after it, and less runs beside what is published. The packages are hashed and kept before any published build is rebuilt, the rebuild runs in a step with no token, and `build.py` hands pip and uv no variable whose name ends in `TOKEN`: rebuilding a recipe with `build_from_source` runs build tools that no hash pins. `compare` reads such a wheel and compares every file in it except `WHEEL` and `RECORD`, where it used to compare only the distribution and version. The index `publish` would write is written first in `packages`, from the card of every release and each new build, so a history the index refuses stops the run before a release is made. A draft release, which a run that died during an upload leaves behind, is no longer taken for a published build or put in the index, and is deleted before its tag is published again. Releases are listed a page at a time with no cap, `publish` also waits for `lint` and the README panel, and every action is pinned to a full commit. Once a month Dependabot opens one pull request that raises every pin that has a newer release, the commit and the version in its comment together; it watches the actions only. The package and index formats are written down in [docs/guide.md](docs/guide.md#the-manifest), which no longer points at pwn-broker's design notes for them.

Published and withdrawn, all on 2026-11-15:

- Build 1 of the six tools and the index, from the first CI run, while the repository was private.
- Build 2 of `certipy` and `targetedkerberoast`, with wheels for Python 3.12, 3.13 and 3.14. `targetedkerberoast` pinned `pycryptodome` 4.5.0 (build 1: 4.4.0).
- `python-3.13` 3.13.18 build 1, and build 3 of `certipy` and `targetedkerberoast` on it, with the dependencies of build 2. The index became schema 2.
- Fixed: CI's rebuild of a published tool failed for want of its runtime in the folder, until `build --skip-index`.
- The repository was made public, and so was pwn-broker. The deploy key and its secret were removed.
- Withdrawn: builds 1 and 2 of `certipy` and `targetedkerberoast`. No box had used them.

Changed on 2026-11-16:

- `fetch.sh` downloads with `curl`, over HTTPS only, and no longer needs the GitHub CLI or a sign-in. Kali packages no `gh`, so the script could not run there until a package source was added by hand. `PWN_SHOP_REPO` now has to name a public repository.
- `fetch.sh` refuses a link or a folder that sits where a zip or the index would go. `mv` would have put the file inside it, which for a link is outside the folder the script was given.
- It refuses an index with a table header `build.py` does not write, such as one with a comment after it, and one that gives a tool's builds as a value in place of `[[tool.build]]` tables. The build under such a header was left out without a word while the index still named its zip.
- A folder path with a control character is refused with the quote and the backslash, and before anything is asked for or made. A folder the script made is removed again when the run fails before anything is in it. `CDPATH` and a folder named `-` no longer send it elsewhere.
- A download gives up when no connection is made in 30 seconds or nothing arrives for a minute. `PWN_SHOP_REPO` has to be exactly `owner/name`.
- `build.py` follows pwn-broker's stricter package rules: the longer list of command names a package may not take, with Python and pip under any versioned name; a version of letters, digits and `. _ + ~ -`; and the longer list of places in the home folder a tool may not claim. No recipe is affected.
- A recipe's `[data] home` may list only a folder named after the tool or one of its commands (`.<name>`, or `<name>` under `.config`, `.local/share`, `.local/state` or `.cache`), as pwn-broker now requires. `ligolo-ng`, the one recipe that lists a folder, lists `.ligolo-proxy`.
- Three more packages, each at build 1: `chisel` 1.12.0 (a command on Kali, and its Linux and Windows binaries to upload), `godpotato` 1.20 and `runascs` 1.5 (Windows files to upload). `PrintSpoofer` was looked at and left out: its repository carries no licence, so it may not be redistributed.
- A recipe's source may be the one file in a plain `.gz`, which is how `chisel` publishes its Linux binary. `member` names the file as the URL does, less the `.gz`.
- Five more packages, each at build 1: `rusthound-ce` 2.5.51 and `git-dumper` 1.0.9 (commands on Kali, `git-dumper` on the `python-3.13` runtime), and `snaffler` 1.0.244, `lazagne` 2.4.7 and `cdk` 1.5.6 (files to upload).

Changed on 2026-11-20:

- A recipe's source may be a whole `zip`, unpacked with `unpack = true` into `files/` or a folder in it, with every entry checked: no links, special files or encrypted entries, nothing outside the folder, and limits on entries and on the bytes written.
- A new kind, `notes`: files to read in pwn-broker's note window, with nothing on PATH and nothing to upload. It is manifest and index schema 3, which pwn-broker 0.1.7 and later read, and `arch = "any"`. CI installs it and checks every playbook's first two lines in place of starting commands.
- A new package, `playbooks` 2026.11.20 build 1: the first release of pwn-playbooks, eight playbooks. The index is schema 3 from its first publish.
- `playbooks` 2026.11.20.1 build 1: pwn-playbooks' second release, with 79 playbooks in place of 8.

Changed on 2026-11-21:

- `playbooks` 2026.11.21 build 1: pwn-playbooks' third release, with 83 playbooks in place of 79. The four new ones are for Active Directory: certificate services, delegation, GPO abuse and lateral movement.
- `playbooks` 2026.11.21.1 build 1: pwn-playbooks' fourth release, with 84 playbooks in place of 83. The new one is for Active Directory: golden and silver Kerberos tickets.
- `playbooks` 2026.11.21.2 build 1: pwn-playbooks' fifth release, still 84 playbooks; the Kerberos ticket playbook now covers diamond and sapphire tickets as well.

Changed on 2026-11-22:

- Thirteen new tool packages: `autorecon` 2026.11.03, `bloodhound-ce` 1.9.1, `bloodyad` 2.5.7, `evil-winrm-py` 1.7.0, `impacket` 0.13.1, `jwt-tool` 2.3.0, `netexec` 1.5.1, `penelope` 0.21.0, `powerview` 2020.08.17, `pypykatz` 0.6.13, `rubeus` 2025.11.14, `sharphound` 2.18.0 and `sshuttle` 2.0.0.
- Four more Windows potato packages: `juicypotato` 0.1, `roguepotato` 1.0 (including `RogueOxidResolver.exe`), `localpotato` 1.1 and `coercedpotato` 2026.07.30 (x64 and x86). SharpEfsPotato, SweetPotato and Hot Potato remain unredistributed because their upstream repositories have no licence.
- `rusthound-ce` 2.5.52 build 1 fixes cleartext-password logging and adds collection timeout, concurrency and pacing controls. `peass-ng` 2026.11.22 build 1 updates the four Linux and Windows enumeration files.
- NetExec and its four custom Git dependencies are pinned to full commits and archive hashes. `wheel_source` builds those archives into pure-Python wheels, `overrides.in` stops transitive resolution at moving branches, and direct requirements in wheel metadata are pinned to the bundled versions. `jwt-tool` builds its two source-only dependencies under the existing opt-in rule.
- Rubeus is compiled deterministically from the official source with .NET SDK 9.0.320 and pinned .NET 4.0 reference assemblies; no unofficial binary mirror is used. The package jobs install the same SDK, and `global.json` prevents a newer installed SDK from being selected.
- The install checker retries a Python help command with a pseudo-terminal only after the specific termios/no-terminal traceback. Penelope uses that path; other tracebacks still fail.
- `playbooks` 2026.11.22 build 1: pwn-playbooks' sixth release, still 84 playbooks; the potatoes playbook now says that JuicyPotato is in pwn-shop.
- `playbooks` 2026.11.22.1 build 1: pwn-playbooks' seventh release, still 84 playbooks; the potatoes playbook adds RoguePotato, LocalPotato and CoercedPotato, which are in pwn-shop.
- `playbooks` 2026.11.22.2 build 1: pwn-playbooks' eighth release, still 84 playbooks; every tool in pwn-shop now has a `tool install` line in the playbooks that use it.
- Two new upload packages: `privesccheck` 2026.10.28-1, itm4n's PrivescCheck.ps1, and `plink` 0.85, PuTTY's plink.exe for 64-bit and 32-bit Windows, pinned to the SHA-256 values in PuTTY's own sha256sums.
- `runascs` 1.5 build 2 adds `Invoke-RunasCs.ps1`, the PowerShell version, from the commit the v1.5 tag names.
- `playbooks` 2026.11.22.3 build 1: pwn-playbooks' ninth release, still 84 playbooks; it says what Kali needs, uses the `plink`, `privesccheck` and `runascs` packages, and names a source for each tool pwn-shop may not carry.
- A new upload package, `mimikatz` 2.2.0-20220919: `mimikatz.exe` for 64-bit Windows and `mimikatz32.exe` for 32-bit, from upstream's release zip, under CC BY 4.0.
- `playbooks` 2026.11.22.4 build 1: pwn-playbooks' tenth release, still 84 playbooks; the golden and silver ticket playbook now gets mimikatz from pwn-shop.
- `playbooks` 2026.11.22.5 build 1: pwn-playbooks' eleventh release, 88 playbooks; it adds PostgreSQL, mail, message queue and IKE playbooks, and labels the steps OffSec bars on the OSCP exam.
- `playbooks` 2026.11.23 build 1: pwn-playbooks' twelfth release, still 88 playbooks; it corrects the mail playbook's IMAP listing and hMailServer path, and the PostgreSQL playbook's file-read prerequisites.
- Documented the limits of `autorecon`'s system-tool dependencies, `evil-winrm-py` compatibility and Kerberos support, and Penelope's always-on MCP socket. PrintSpoofer, SharpGPOAbuse and AccessChk remain unredistributed for licensing reasons.

Changed on 2026-11-23:

- The card of a build that builds a dependency from source names what it was built from: each such distribution's `requirements.lock` line with its hashes, and each `[[wheel_source]]` archive's SHA-256 with the build environment it sets, each named once. `compare` checks them, so a recipe cannot move to another commit or archive at the same version without a new build; a card published before this has none, and is compared as before.
- CI keeps the packages for `publish`, and records one SHA-256 of them, right after they are built and checked, before pwn-broker's install takes its dependencies from PyPI and the install check starts every packaged tool. `publish`, and the `kali` job before it installs them, refuse packages that do not give that SHA-256. Before, a step that ran later could have changed a zip and its card together, and `publish`, which checks each zip against its card, would have published them.
- `nmap` is a reserved command name, as pwn-broker's `scan` runs it by name, and `start` a reserved name in a command's `env`, as pwn-broker sets it itself: `check` refuses both, as pwn-broker already did at install.
- `compare` now notices a new version of a distribution a recipe builds from source, such as pwn-report in `report`: it still leaves out such a wheel's bytes and the hash on its `wheels.lock` line, which differ between builds by nature, but no longer its distribution and version, read from the wheel's name, or the line's version; the name's spelling and tags, which the unpinned build tools decide, do not count. Before, the recipe could move to a new version without a new build, and the published package would quietly stay on the old one.
- `check` and every build now refuse a package entry the way pwn-broker's own unpacking does, rule for rule: a name longer than 4,096 bytes, with a part longer than 255 bytes or more than 64 parts, or holding a colon or a control character; a stored entry whose compressed size differs from its size; and more than 10,000 files and folders once the folders its names imply are counted. Every package CI installs already met them, as pwn-broker refuses such an entry at install.
- A new Python package, `report` 0.1.0: the `pwn-report` command, which turns a pwn-broker finished or exported archive into a private, evidence-linked report folder, built from pwn-report v0.1.0's sdist, pinned to the SHA-256 in that release's `SHA256SUMS.txt`, on `python-3.13`. It has no dependencies.

Changed on 2026-11-25:

- A new package, `hash-bait` 1.0.0: the `hash-bait` command, which drops poisoned shortcuts on SMB shares to coerce NTLM hashes, from hash-bait v1.0.0's Linux x86-64 musl archive, pinned to the SHA-256 in that release's `SHA256SUMS.txt`.
- `playbooks` moves to 2026.11.25: forty-four new playbooks across web, foothold, privesc and AD, and the responder playbook's share baiting now uses `hash-bait`.
- `hash-bait` moves to 1.0.1: colour output also honours `TERM=dumb`, terminals without truecolour get the brand's 16-colour row, and `--version` prints the `v` prefix.

Changed on 2026-11-26:

- A new package, `undertow` 1.3.0 (kind `both`): the `undertow` static SSH server for bind and reverse shells with PTY, SFTP and port forwarding, plus its Linux and Windows binaries to upload, from Undertow v1.3.0's release archives, pinned to the SHA-256 values in that release's `SHA256SUMS.txt`.
- `undertow` becomes `shell-tunnel` 1.4.0 as the tool is renamed to the RFS naming rule upstream; the recipe, commands and uploads take the new name from shell-tunnel v1.4.0's release archives, and the `undertow` package is withdrawn.
- `playbooks` moves to 2026.11.26: the shells playbook gains the shell-tunnel section (handler, dial-home, bind mode and the ssh/SFTP/forwarding workflow).
- `playbooks` moves to 2026.11.27: the shells playbook starts the shell-tunnel listener with `-N`, so the listener on Kali carries only the callback; the forty-four playbooks of 2026.11.25 are in the form the rest use, with their commands corrected against each tool's own source.
- `report` moves to 0.1.1, built from pwn-report v0.1.1's sdist: a name that starts a line stays text in `report.md`, control and format characters are written as escapes in `report.json`, and checking a large archive no longer slows with the number of targets.
- `playbooks` moves to 2026.11.27.1: the ADCS, delegation, GPO abuse and lateral movement playbooks have their commands corrected against certipy, evil-winrm, Rubeus and pyGPOAbuse, and the relays in the ADCS playbook name the CA server as their target.
- `shell-tunnel` moves to 1.4.2: the connect commands print without a `$` prefix, with numbered titles and a blank line between the two steps for clean copy-paste.
- A new package, `ad-sweep` 0.1.0: four isolated Active Directory enumeration modules with NetExec, from ad-sweep v0.1.0's Linux x86-64 glibc executable, pinned to the SHA-256 in that release's `SHA256SUMS.txt`. NetExec remains a separate prerequisite: `tool install ad-sweep` does not install it, so run `tool install netexec` separately.
- A new package, `cred-spray` 1.0.0 build 1: bounded, protocol-aware credential spraying for authorized testing, built from cred-spray v1.0.0's SHA-256-pinned sdist on the `python-3.13` runtime, with 51 locked distributions. External service backends remain separate prerequisites.
- Manifest, card and index schema 4 adds ordinary `depends` relationships and optional `[[backend]]` declarations, carried without changing older cards. The build validates providers and installable targets, rejects hard-dependency cycles, and supports mixed catalogs that also contain schema-3 notes builds. pwn-broker 0.1.14 reads the new metadata.
- `ad-sweep` 0.1.0 build 2 declares NetExec as an ordinary dependency, so a minimal install brings NetExec and its runtime automatically. Its upstream executable and SHA-256 pin are unchanged.
- `cred-spray` 1.0.0 build 2 declares five optional backends: Nmap, package-backed NetExec, FreeRDP (`xfreerdp3` or `xfreerdp`), ipmitool and Ruby evil-winrm. A minimal install selects none; `tool install cred-spray --full` selects all five, with a displayed confirmation plan for missing apt packages. `tool doctor cred-spray` reports them without changing the machine.

Changed on 2026-11-27:

- `shell-tunnel` 1.4.2 build 2 corrects its three examples; the binaries are unchanged. The handler is `shell-tunnel -l -N -v -p 4444`. Without `-N` it is a full SSH server on every interface that takes the tool's published default password, so anyone who could reach the port had a shell on the Kali machine; with it, shell, exec and SFTP requests are denied and the reverse forward a callback needs is still granted. The two dial-home lines are `-d -p 4444 {lhost}`: the target is a host and the port is `-p`, and `{lhost}:4444` was read as a host of that name on the default port 31337, so the callback never arrived.
- Each package under the GPL or the LGPL names the exact source of its build. A `[source_code]` table in its recipe gives the full upstream commit the pinned files were made from, the tag that names it when upstream has one, and upstream's source archive for it; the build's card carries the table and its release notes print it as a `Source code:` line under the licence. `build.py` refuses a recipe under the GPL, the AGPL, the LGPL or the MPL that has no such table. The zip and the index are as they were: a card without the table is written without the field, so every other published build still rebuilds to its own card. Fifteen packages get a new build that carries the line, with the same upstream files as the build before: build 2 of `autorecon`, `juicypotato`, `jwt-tool`, `lazagne`, `ligolo-ng`, `peass-ng`, `penelope`, `pspy`, `roguepotato`, `sharphound`, `snaffler` and `sshuttle`, build 3 of `runascs` and `shell-tunnel`, and build 4 of `targetedkerberoast`. [docs/PACKAGES.md](docs/PACKAGES.md#source-code) lists each one's source. Each upstream `LICENSE` at the named commit was compared with the one in the recipe, and all fifteen are the same bytes.

Changed on 2026-11-29:

- `report` moves to 0.1.2, built from pwn-report v0.1.2's sdist: every report also has `report.html`, the same report as a page to read a box back in a browser, with screenshots shown as pictures, copied scans and exploits in fold-outs and the notes as typed. It has no script, loads nothing from the network and never links a copy a browser would run.

Changed on 2026-11-30:

- A new package, `sliver` 1.7.9: the `sliver-server` and `sliver-client` commands on Kali, from BishopFox Sliver v1.7.9's Linux x86-64 binaries, pinned to the SHA-256 digests in GitHub's release API and checked against upstream's minisign signatures. Its GPL source is the commit named by that tag.
- `playbooks` moves to 2026.11.30: pwn-playbooks' release with 135 playbooks, adding `sliver` for this repository's `sliver` package, `mythic` and `havoc`, and the new placeholder `<C2Domain>`.

Changed on 2026-12-04:

- `playbooks` moves to 2026.12.04: pwn-playbooks' release with 143 playbooks, adding `exam-report`, `aws`, `auth-sessions`, `av-evasion`, `s3-compatible-services`, `restricted-sessions`, `symlink-attacks` and `forest-trusts`, and extending eighteen others.

Changed on 2026-12-19:

- Nine new build-1 packages for the SEC665 course: `terraform` 1.17.3, `packer` 1.16.3, `pulumi` 3.281.0, `gophish` 0.12.1, `sharpsccm` 2.0.14, `azurehound` 3.1.6, `trufflehog` 3.100.2, `gitleaks` 8.30.1 and `donut` 1.1. The catalog has 51 recipes. Every upstream asset is pinned by size and SHA-256, with its executable member and licence recorded.
- `sharpsccm`, `azurehound` and `trufflehog` carry `[source_code]` with their exact upstream tag, full release commit and source archive. `terraform` and `packer` carry the upstream Business Source License 1.1 text.

- `playbooks` moves to 2026.12.18: 166 playbooks from pwn-playbooks v2026.12.18, adding the 23 SEC665 playbooks.
- Three more build-1 packages for the SEC665 course: `responder` 2026.06.10, `mitm6` 0.3.0 and `krbrelayx` 2026.10.23, with every dependency hash-locked for the `python-3.13` runtime. The catalog has 54 recipes. `krbrelayx` includes its relay, ADIDNS, SPN and printer-coercion commands. `responder` and `mitm6` use the hash-pinned `netifaces-plus` wheel, which supplies the compatible `netifaces` module on CPython 3.13; their source trees and all three tools' GPL or MIT source attributions remain pinned.
- Two more build-1 packages: `ansible` 2.22.1 and `sccmhunter` 2.0.0. The catalog has 56 recipes. Ansible uses upstream's official PyPI wheel because the GitHub source ZIP stores the `ansible_release.py` symlink target as plain text. SCCMHunter ships the pinned source tree and its `find`, `smb`, `http`, `mssql`, `relay`, `show`, `admin` and `dpapi` commands. Evilginx 1.1.0 remains unpublished on a compatibility hold: it is Python 2-only and tied to OpenResty 1.11.2.2 and `certbot-auto`, not a supported Python 3.13 package.
