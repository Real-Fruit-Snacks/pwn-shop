# pwn-shop

Tool packages for pwn-broker, built from upstream releases

<picture>
  <source media="(max-width: 640px) and (prefers-color-scheme: dark)" srcset="docs/assets/panel-dark.svg">
  <source media="(max-width: 640px)" srcset="docs/assets/panel-light.svg">
  <source media="(prefers-color-scheme: dark)" srcset="docs/assets/cover-dark.svg">
  <img src="docs/assets/cover-light.svg" alt="Pwn Shop. An orange cable car carries a parcel across an alpine lake at sunrise." width="100%">
</picture>

```text
forest/dc01 > tool install certipy
  ok    python-3.13 3.13.18 installed (runtime, 34 MB)
  ok    certipy 5.1.0 installed
  run   certipy   from any terminal
```

- **Pinned packages:** 73 recipes covering Active Directory, enumeration, privesc, pivoting, playbooks, and reporting — every upstream file and git source pinned by size and SHA-256, every wheel by SHA-256, and so are the tools that build a wheel from source. CI rebuilds every published package and compares its contents; in a wheel built from source, only the two files that name the build tool may differ.
- **Zero Kali pollution:** Python tools run on an isolated `python-3.13` runtime package and never shadow system Python; `finish` in [pwn-broker](https://github.com/Real-Fruit-Snacks/pwn-broker) removes them cleanly.
- **Offline mirror ready:** Run `sh fetch.sh ~/pwn-packages` to verify and mirror the entire published index locally (`tools_index` in `/opt/pwn-broker/config.toml`).
- **CI verified in Kali:** Every package is tested with `pwn-broker`'s installer inside an offline Kali Linux container before publishing.

## Pwn handbook

[Broker](https://real-fruit-snacks.github.io/pwn-broker/) · [Term](https://real-fruit-snacks.github.io/pwn-term/) · **Shop** · [Playbooks](https://real-fruit-snacks.github.io/pwn-playbooks/) · [Report](https://real-fruit-snacks.github.io/pwn-report/)

Looking for the desktop terminal? Get [pwn-term](https://real-fruit-snacks.github.io/pwn-term/#downloads) separately for Windows or Linux.

## Documentation

- [Project Page (pwn handbook)](https://real-fruit-snacks.github.io/pwn-shop/)
- [All 73 Packages, Offline Mirror, Configuration & Known Issues](docs/PACKAGES.md)
- [Package Format & Build Guide](docs/guide.md) · [Tested Record & Limits](docs/tested.md)
- [Changelog](CHANGELOG.md) · [Contributing](CONTRIBUTING.md) · [Security](https://github.com/Real-Fruit-Snacks/pwn-shop/security/policy)
- [Issues](https://github.com/Real-Fruit-Snacks/pwn-shop/issues): questions and bug reports

## Reporting an issue

Keep personal details and private system names out of public reports.
Check screenshots for account details before sharing them.
Use the [security policy](https://github.com/Real-Fruit-Snacks/pwn-shop/security/policy) for sensitive reports.

## License

[MIT](LICENSE) for this repository's code; each package carries its upstream tool's licence. Not affiliated with upstream projects.

Many of these are offensive security tools. Use them only on systems you own or have written permission to test.
