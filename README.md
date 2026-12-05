# NetBeez agent installation

`agent_setup.sh` installs a NetBeez Network Agent on a Debian-based host and registers it with your dashboard. On a host that is not already a NetBeez image, it adds the NetBeez apt repository and installs the `netbeez-agent` package. It then uses your Server Secret Key to retrieve the dashboard address and the agent TLS certificate, writes them under `/etc/netbeez`, and restarts the agent.

## Requirements

- A 64-bit Debian or Ubuntu host, or a Debian-based appliance image such as a Raspberry Pi, a switch app-hosting VM, or a cloud instance.
- A root shell, or `sudo`.
- Outbound access to `https://ims.netbeez.net` and `http://repo.netbeez.net`.
- The Server Secret Key for your dashboard. Administrators copy it from **Settings → Information & Health**. See [Locating Your NetBeez Server Secret Key](https://help.netbeez.net/en/articles/18547182).

## Usage

Download the script and register the agent:

```bash
curl -L -O https://raw.githubusercontent.com/netbeez/agent-installation/master/agent_setup.sh
sudo bash agent_setup.sh --secret=<server_secret_key>
```

When the script finishes, the agent appears under **Agents → Network Agents**.

The same commands are available in the dashboard for administrators at **Agents → Network Agents → Install Network Agent**.

Logs are written to `/var/log/netbeez/agent_setup_sh/agent_setup.log`.

To upgrade an agent that is already installed, update the package instead of re-running this script:

```bash
sudo apt-get update
sudo apt-get install netbeez-agent
```

### Options

| Option | Purpose |
| --- | --- |
| `--secret=<key>` | Install (when needed) and register the agent with the dashboard that owns this Server Secret Key. |
| `--modify-interface` | Raspberry Pi only. Prompt to enable or disable the onboard Wi-Fi module, which selects a Wi-Fi or wired agent. Skips package installation and registration. Changing the wireless module reboots the Pi. |
| `--container-agent` | Skip package installation and only request the dashboard host, port, and agent certificate. For images that already include `netbeez-agent`. |
| `--help` | Print usage. |

Pass `--secret` or `--modify-interface`.

On a Raspberry Pi, a `--secret` run also asks whether to disable the onboard Wi-Fi module:

- Answer `y` to register a **wired** sensor, or when you will use an external Wi-Fi adapter.
- Answer `n` to leave onboard Wi-Fi enabled and register a **Wi-Fi** sensor.

Run `--modify-interface` later to change that choice without reinstalling. See [Convert an Agent Between Wired and Wireless](https://help.netbeez.net/en/articles/18547121).

Hosts that already have a NetBeez image (`/usr/local/netbeez` is present) skip the package install and only receive dashboard configuration and the certificate.

## Agent guides

Platform-specific images, consoles, and interface choices are documented in the NetBeez help center. These guides provision the agent with this script:

| Agent | Guide |
| --- | --- |
| Linux software agent (Debian / Ubuntu) | [Install NetBeez Agents](https://help.netbeez.net/en/articles/18547298) |
| Raspberry Pi DIY wired or Wi-Fi sensor | [Raspberry Pi DIY Agent Setup](https://help.netbeez.net/en/articles/18547341) |
| Raspberry Pi wired and Wi-Fi conversion | [Convert an Agent Between Wired and Wireless](https://help.netbeez.net/en/articles/18547121) |
| NVIDIA Cumulus Linux | [Cumulus Linux - Install a NetBeez Agent](https://help.netbeez.net/en/articles/18547523) |
| Cisco Catalyst 9000 (IOS-XE 16.9.x) | [Cisco Catalyst 9000 - NetBeez App Hosting (IOS-XE 16.9.x)](https://help.netbeez.net/en/articles/18547492) |
| Cisco ISR 4000 virtual service | [Cisco ISR 4000 - Running the NetBeez Agent as a Virtual Service](https://help.netbeez.net/en/articles/18547499) |
| Extreme Networks application hosting | [Extreme Networks - Integrated Application Hosting with NetBeez](https://help.netbeez.net/en/articles/18547527) |
| AWS EC2 (Debian 12 or Ubuntu 22.04) | [Deploying a NetBeez Agent to AWS EC2](https://help.netbeez.net/en/articles/18547508) |

## Support

If the script exits with an error, contact [support@netbeez.net](mailto:support@netbeez.net) and include `/var/log/netbeez/agent_setup_sh/agent_setup.log`.
