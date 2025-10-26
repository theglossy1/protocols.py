#!/usr/bin/env python3

import sys
import platform

if platform.system() != 'Linux':
    print(f"This script requires Linux.")
    sys.exit(1)

if sys.version_info < (3, 6):
    print(f"This script requires Python 3.6 or higher.")
    print(f"You are currently running Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")
    sys.exit(1)

import argparse
import ipaddress
import json
import os
import re
import subprocess

def is_valid_ip(input):
    """Check if the input string is a valid IP address (IPv4 or IPv6)."""
    try:
        ipaddress.ip_address(input)
        return True
    except ValueError:
        return False

def listeners(lsof_result, include_local=False):
    listener_dict = {}
    proc_set = set()
    binding_set = set()
    ip_port = re.compile('(.*):([0-9]+)$')

    for line in lsof_result.strip().split('\n'):
        parts = line.split()
        bind_ip_port = ip_port.search(parts[8])
        if bind_ip_port is None:
            continue
        else:
            bind_ip = bind_ip_port.group(1)
            if bind_ip.startswith('['):
                address_family = '6'
            elif bind_ip.startswith('*'):
                address_family = '*'
            else:
                address_family = '4'

        bind_ip = bind_ip.replace('[','').replace(']','')

        if include_local == False and (bind_ip == '::1' or bind_ip.startswith('127.')):
            continue

        # Violates the DRY principle, but c'est la vie
        if parts[7] == 'TCP':
            if len(parts) > 9 and 'LISTEN' in parts[9]:
                binding = f"tcp/{parts[8]}"
                binding_set.add(binding)
                listener_dict[binding] = {}
                listener_dict[binding]['proto'] = 'tcp'
                listener_dict[binding]['ip'] = '*' if bind_ip == '*' else ipaddress.ip_address(bind_ip)
                listener_dict[binding]['address_family'] = address_family
                listener_dict[binding]['port'] = int(bind_ip_port.group(2))
                # general
                pid = int(parts[1])
                proc_set.add(pid)
                listener_dict[binding]['pid'] = pid
        elif parts[7] == 'UDP':
            if len(parts) > 8 and '->' not in parts[8]:
                binding = f"udp/{parts[8]}"
                binding_set.add(binding)
                listener_dict[binding] = {}
                listener_dict[binding]['proto'] = 'udp'
                listener_dict[binding]['ip'] = '*' if bind_ip == '*' else ipaddress.ip_address(bind_ip)
                listener_dict[binding]['address_family'] = address_family
                listener_dict[binding]['port'] = int(bind_ip_port.group(2))
                # general
                pid = int(parts[1])
                proc_set.add(pid)
                listener_dict[binding]['pid'] = pid

    for pid in proc_set:
        # Not particularly efficient, but good enough
        process_name = subprocess.run(['readlink', '-f', f"/proc/{pid}/exe"], capture_output=True, text=True).stdout.strip()
        for binding in listener_dict:
            if listener_dict[binding]['pid'] == pid:
                listener_dict[binding]['process_name'] = process_name

    return listener_dict

def established():
    """Will find established connections and output them (not yet implemented)."""
    # TODO: This whole thing
    ip_br_a_result = subprocess.run(
        ['ip', '-br', 'a'],
        capture_output=True,
        text=True,
        check=True
    )

    ip_data = ip_br_a_result.stdout
    local_addresses = []

    for line in ip_data.strip().split('\n'):
        parts = line.split(maxsplit=2)
        if len(parts) >= 3:
            for ip in parts[2].split():
                local_addresses.append(ip.split('/')[0])

    return local_addresses

def multi_sort_key(item):
    binding, info = item
    key_values = []
    for field in sort_fields:
        if field == 'ip_address':
            if isinstance(info['ip'], ipaddress.IPv4Address) or isinstance(info['ip'], ipaddress.IPv6Address):
                key_values.append(ipaddress.get_mixed_type_key(info['ip']))
            else:
                key_values.append((0, ''))
        elif field == 'address_family':
            # Sort order: '*', '4', '6' 
            if info['address_family'] == '*':
                key_values.append(0)
            elif info['address_family'] == '4':
                key_values.append(1)
            else:  # '6'
                key_values.append(2)
        elif field == 'process_name' and not args.full_path:
            # Sort by basename of executable if the short path is preferred
            import os
            key_values.append(os.path.basename(info['process_name']))
        else:
            key_values.append(info[field])
    return tuple(key_values)

if __name__ == "__main__":
    import sys

    # Check if running as root (UID 0)
    if os.getuid() != 0:
        print("Error: This program must be run as root")
        try:
            response = input("Do you want to display the help? (Y/n): ").strip().lower()
            if response == '' or response.startswith('y'):
                sys.argv.append('-h')
            else:
                exit(1)
        except (KeyboardInterrupt, EOFError):
            print("\nExiting...")
            exit(1)

    parser = argparse.ArgumentParser(description="List network listeners with sorting options.")

    parser.add_argument("-s","--sort", action="store", dest="sort_type", 
                       help="Sort output by comma-separated fields. Available fields: ip_address, port, pid, proto, process_name. Default is 'port,proto'. Example: --sort=process_name,port",
                       default="port,proto")
    parser.add_argument("-r","--reverse", action="store_true", dest="reverse_sort", 
                       help="Reverse the sort order.",
                       default=False)
    parser.add_argument("-f","--format", action="store", dest="format_type", 
                       help="Specify format output. Valid options are: table, csv, json. Default is 'table'. Example: --format=table",
                       default="table")
    parser.add_argument("-q","--quiet", action="store_true", dest="suppress_header", 
                       help="Suppress the header in the table output.",
                       default=False)
    parser.add_argument("-p","--pathname", action="store_true", dest="full_path", 
                       help="Show full path of the executable instead of just the basename.",
                       default=False)
    parser.add_argument("-i","--include-local", action="store_true", dest="include_local", 
                       help="Include local addresses in the output.",
                       default=False)

    args = parser.parse_args()

    # If non-root user requested help and confirmed, exit after showing help
    if os.getuid() != 0 and ('-h' in sys.argv):
        exit(0)

    # Parse sort fields
    sort_fields = [field.strip() for field in args.sort_type.split(',')]
    valid_fields = ['ip_address', 'port', 'pid', 'proto', 'process_name', 'address_family']

    # Validate sort fields
    for field in sort_fields:
        if field not in valid_fields:
            print(f"Error: '{field}' is not a valid sort field. Valid fields are: {', '.join(valid_fields)}")
            exit(1)

    # Validate format type
    valid_formats = ['table', 'csv', 'json']
    if args.format_type not in valid_formats:
        print(f"Error: '{args.format_type}' is not a valid format. Valid formats are: {', '.join(valid_formats)}")
        exit(1)

    if args.format_type == 'table':
        try:
            from tabulate import tabulate
        except ImportError:
            print("Error: tabulate module is required for table formatting.")
            print("Install it with: pip install tabulate")
            exit(1)

    lsof_result = subprocess.run(
        ['lsof', '-iTCP', '-iUDP', '-nP'],
        capture_output=True,
        text=True,
        check=True
    )

    r = listeners(lsof_result.stdout, include_local=args.include_local)
    sorted_items = sorted(r.items(), key=multi_sort_key, reverse=args.reverse_sort)

    # Format output based on user selection
    if args.format_type == 'table':
        # Prepare data for table format
        headers = ['Protocol', 'IP Address', 'Port', 'Address Family', 'PID', 'Process Name']
        table_data = []

        for binding, info in sorted_items:
            ip_str = str(info['ip']) if info['ip'] != '*' else '*'
            if args.full_path:
                process_name = info['process_name'] if info['process_name'] else 'N/A'
            else:
                process_name = os.path.basename(info['process_name']) if info['process_name'] else 'N/A'

            table_data.append([
                info['proto'].upper(),
                ip_str,
                info['port'],
                info['address_family'],
                info['pid'],
                process_name
            ])

        if args.suppress_header:
            print(tabulate(table_data, headers=[], tablefmt='plain'))
        else:
            print(tabulate(table_data, headers=headers, tablefmt='table'))

    elif args.format_type == 'csv':
        print("protocol,ip_address,port,address_family,pid,process_name")
        for binding, info in sorted_items:
            ip_str = str(info['ip']) if info['ip'] != '*' else '*'
            if args.full_path:
                process_name = info['process_name'] if info['process_name'] else 'N/A'
            else:
                process_name = os.path.basename(info['process_name']) if info['process_name'] else 'N/A'
            print(f"{info['proto']},{ip_str},{info['port']},{info['address_family']},{info['pid']},{process_name}")

    elif args.format_type == 'json':
        json_data = []
        for binding, info in sorted_items:
            # Convert IP address objects to strings for JSON serialization
            info_copy = info.copy()
            if info_copy['ip'] != '*':
                info_copy['ip'] = str(info_copy['ip'])
            if args.full_path:
                info_copy['process_name'] = info_copy['process_name'] if info_copy['process_name'] else 'N/A'
            else:
                info_copy['process_name'] = os.path.basename(info_copy['process_name']) if info_copy['process_name'] else 'N/A'
            json_data.append(info_copy)

        print(json.dumps(json_data, indent=2))
