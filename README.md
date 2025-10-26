# protocols.py

This is a Linux tool to display a list of tcp and udp ports that are listening on a system. There are built-in tools to do this: `netstat`, `ss`, `lsof`, to name a few. But I don't love the outputs of those. This tool aims to create a simple, sortable table (or json or csv) of all listeners and their accompanying processes.

## Running
In order to run this, you need at least Python 3.6 (which should not be difficult in 2025). The only external module required is `tabulate`, indicated in the included `requirements.txt` file.

## Sample output and explanation
This is a snippet of one of my servers with the default sorting output (see [Usage](#usage) section for sorting options).

```
Protocol    IP Address         Port  Address Family     PID  Process Name
----------  ---------------  ------  --------------  ------  ------------
TCP         *                    22  *               224441  sshd
TCP         192.168.1.244        53  4               212762  named
UDP         192.168.1.244        67  4               239726  kea-dhcp4
UDP         2001:db8::d2f3      123  6               170419  ntpd
TCP         *                  3128  *               170874  squid
TCP         *                 10000  *               170715  perl
```

The columns are:
- **Protocol** is either TCP or UDP
- **IP Address** is the listening address or * if bound to all addresses
- **Port** is the TCP or UDP port number
- **Address Family** is either 4, 6, or *
- **PID** is the process ID that "owns" the listener
- **Process Name** is the process's name that goes with the PID

## Usage

`-s` or `--sort` `SORT_TYPE`, which can be a comma-separated list of the following options:
- `ip_address` - Sorts by * (listening on both), IPv4, IPv6
- `proto` - Protocol: TCP/UDP (i.e., put all TCP listeners first)
- `port` - TCP or UDP port number
- `pid` - Process ID (useful for showing longest-running processes first)
- `process_name` - Name of the process running

`-r` or `--reverse` to sort in descending order

`-f` or `--format` `FORMAT_TYPE`, which can be one of:
- `table` (default)
- `json` - JavaScript Object Notation
- `csv` - Comma-Separated Values

`-q` or `--quiet` leaves the headers off when displayed in table format

`-p` or `--pathname` to display the "owning" process's full path name (e.g., `/usr/sbin/ntpd` vs. the default basename of `ntpd`)

`-i` or `--include-local` to also display ports listening on localhost. Default is to hide loopback interfaces.
