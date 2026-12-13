import socket
import ipaddress
import psutil

# Function to get available networks on the local machine
def get_available_networks():
    networks = []
    stats = psutil.net_if_stats()

    for interface, addresses in psutil.net_if_addrs().items():

        if interface not in stats or not stats[interface].isup:
            continue

        for address in addresses:

            if address.family != socket.AF_INET:
                continue

            if address.ptp or not address.netmask:
                continue

            ip = ipaddress.IPv4Address(address.address)

            if ip.is_loopback or ip.is_link_local:
                continue

            network = ipaddress.IPv4Network(
                f"{address.address}/{address.netmask}",
                strict=False
            )

            if network.prefixlen >= 31:
                continue

            networks.append({
                "interface": interface,
                "host": address.address,
                "network": str(network)
            })

    return networks


def select_network():
    networks = get_available_networks()

    if not networks:
        raise RuntimeError("No available LAN network found.")

    if len(networks) == 1:
        return networks[0]

    print("\nAvailable networks:")

    for index, network in enumerate(networks, start=1):
        print(
            f"{index}. {network['interface']} - "
            f"{network['host']} ({network['network']})"
        )

    while True:
        choice = input("Select your trusted network: ").strip()

        if choice.isdigit():
            index = int(choice) - 1

            if 0 <= index < len(networks):
                return networks[index]

        print("Invalid selection. Try again.")