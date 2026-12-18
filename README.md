# EtherSnake Sigma Detections

Sigma rules to detect the **EtherSnake** Python backdoor associated with exploitation of **NemesIIS (CVE-2026-142748)** on Microsoft IIS servers.

Based on research published by [ANY.RUN](https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/).

## Overview

EtherSnake is a Python-based implant that can survive patching of the NemesIIS vulnerability. It is typically delivered via encoded PowerShell from the IIS worker process (`w3wp.exe`), stages a portable Python runtime under `%TEMP%\EdgeComponentStaging`, and resolves its command-and-control (C2) address dynamically from an Ethereum smart contract (EtherHiding technique). Persistence is attempted by mimicking Microsoft Edge update components.

These rules cover:
- Initial exploitation indicators from `w3wp.exe`
- Implant staging (`pythonw.exe` under EdgeComponentStaging)
- Ethereum-based C2 resolution behavior
- Persistence artifacts
- Direct matches against known IOCs

## Indicators of Compromise (from ANY.RUN)

| Type     | Indicator                                      | Role                     |
|----------|------------------------------------------------|--------------------------|
| URL      | `http://45.86.68.64/1.ps1`                    | Loader delivery          |
| IP       | `45.86.68.64`                                 | Loader delivery          |
| Domain   | `plexmex1bcd.tech`                            | C2 (first address)       |
| Domain   | `proxy2.plexmex1bcd.tech`                     | C2 (current address)     |
| IP       | `68.164.5.179`                                | C2                       |
| IP       | `85.192.42.38`                                | First C2 domain address  |
| SHA-256  | `802d0178d4577b71094561bf590cb682c0fb4fcb8d5797e6ad4c2ade4f23edb9` | Loader           |
| SHA-256  | `de2282e3aa44d3876c1c242c98428bfb8c6c99d2143712afb2104621a8de1728` | Implant          |
| Contract | `0xe2204a0869ace9db931fb79730ae9fa867a67de8` | Ethereum C2 storage      |
| Wallet   | `0x9273d0f83E040300d0AF2CCd6e36d80626ee844e` | Contract creator         |

## Sigma Rules

| Rule File | Description |
|-----------|-------------|
| [rules/nemesiis-ethersnake-exploitation.yml](rules/nemesiis-ethersnake-exploitation.yml) | Detects NemesIIS exploitation leading to EtherSnake staging |
| [rules/ethersnake-ethereum-c2.yml](rules/ethersnake-ethereum-c2.yml) | Detects Python processes resolving multiple Ethereum providers |
| [rules/ethersnake-persistence.yml](rules/ethersnake-persistence.yml) | Detects Edge-mimicking persistence artifacts and known hashes |
| [rules/ethersnake-network-iocs.yml](rules/ethersnake-network-iocs.yml) | Detects connections to known EtherSnake infrastructure |

## Usage

Convert these rules to your SIEM using [sigma-cli](https://github.com/SigmaHQ/sigma-cli) or equivalent tooling (e.g., for Microsoft Sentinel, Splunk, Elastic, etc.).

## References

- [ANY.RUN Blog: EtherSnake Backdoor Can Survive Microsoft’s NemesIIS Patch](https://any.run/cybersecurity-blog/nemesiis-ethersnake-backdoor/)
- CVE-2026-142748 (NemesIIS)
