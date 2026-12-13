# Need to allow the SecureDrop to discover others clients on the same network. This can be done by broadcasting a message to the local network and listening for responses from other clients. And We gonna be use UDP for broadcasting and listening for responses.
# Allows all iPv4 network interfaces rather than only your own computers
import socket
import time
import psutil
import threading
import ipaddress
import os

DISCOVERY_PORT = 5051 #
DISCOVERY_MESSAGE = b"SECUREDROP_DISCOVERY" # message to broadcast for discovery

#listen for discovery messages from other clients on the network
def listen_for_discovery(stop_event, ready_event, network_config):
    trusted_network = ipaddress.IPv4Network(
        network_config["network"]
    )


    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server: #this is a UDP socket
        try:
            server.bind(("0.0.0.0", DISCOVERY_PORT)) # set the socket to listen on all interfaces and the discovery port
            server.settimeout(1) #set a timeout for the socket to allow checking for stop_event
            ready_event.set() #set the ready_event to indicate that the listener is ready
        except OSError as error:
            print(f"\nUnable to start UDP listener: {error}")
            stop_event.set() #set the stop_event to stop the discovery listener
            ready_event.set()
            return

        while not stop_event.is_set():
            try:
                message, address = server.recvfrom(4096)
                peer_ip = ipaddress.IPv4Address(address[0])

                if peer_ip not in trusted_network:
                    continue

                if message == DISCOVERY_MESSAGE:
                    server.sendto(
                        b"SECUREDROP_ONLINE",
                        address)

            except socket.timeout:
                continue


# sends a discovery message to the local network and waits for responses from other clients

def discover_peers(network_config, timeout=3):
    trusted_network = ipaddress.IPv4Network(
        network_config["network"]
    )


    peers = set() #set to store unique peers

    local_ips = get_local_ip_addresses() #get local IP addresses to avoid adding self to the list of peers

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client:
        client.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1) #allow broadcasting

        client.bind((network_config["host"], 0))

        #send discovery message to the local network
        for broadcast_address in [
            str(trusted_network.broadcast_address)
        ]:
            try:
                client.sendto(
                    DISCOVERY_MESSAGE,
                    (broadcast_address, DISCOVERY_PORT)
                )
            except OSError as error:
                print(f"Broadcast failed on {broadcast_address}: {error}")

        deadline = time.monotonic() + timeout #set a deadline for waiting for responses

        while True:
            remaining = deadline - time.monotonic()

            if remaining <= 0:
                break

            client.settimeout(remaining) #set the timeout for receiving responses

            try:
                message, address = client.recvfrom(1024) #receive message from any address

                if message == b"SECUREDROP_ONLINE":
                    peer_ip = ipaddress.IPv4Address(address[0])

                    if peer_ip not in trusted_network:
                        continue

                    if address[0] not in local_ips:  #prevent adding self to the list of peers
                        peers.add(address[0])

            except socket.timeout:
                break

    return list(peers)

def get_broadcast_addresses(trusted_network):
    addresses = set() #set to store unique broadcast addresses
    interface_stats = psutil.net_if_stats() #get network interface stats

    for interface, addrs in psutil.net_if_addrs().items(): #get network interfaces and their addresses

        #skip interfaces that are down or not running
        if interface in interface_stats:
            if not interface_stats[interface].isup:
                continue

        for connection in addrs:
            if  connection.family != socket.AF_INET:
                continue

            if ipaddress.IPv4Address(connection.address).is_loopback:
                continue

            if connection.ptp:
                continue

            if ipaddress.IPv4Address(connection.address) not in trusted_network:
                continue

            if connection.broadcast:
                addresses.add(connection.broadcast)

            elif connection.netmask:
                try:
                    network = ipaddress.IPv4Network(
                        f"{connection.address}/{connection.netmask}",
                        strict=False
                    )
                    if network.prefixlen < 31:
                        addresses.add(str(network.broadcast_address))

                except ValueError:
                    continue

    return list(addresses)



def get_local_ip_addresses():
    addresses = set() #set to store unique local IP addresses

    for interface, addrs in psutil.net_if_addrs().items(): #get network interfaces and their addresses
        for connection in addrs:
            if connection.family == socket.AF_INET:
                addresses.add(connection.address) #stores addresses without duplicates

    return addresses
#broadcasts a discovery message to the local network and listens for responses from other clients
def start_discovery_listener(network_config):
    stop_event = threading.Event()
    ready_event = threading.Event()

    discovery_thread = threading.Thread(
        target=listen_for_discovery,
        args=(stop_event, ready_event, network_config),
        daemon=True
    )

    discovery_thread.start()

    if not ready_event.wait(timeout=5) or stop_event.is_set():
        stop_event.set()
        discovery_thread.join(timeout=5)
        raise RuntimeError("UDP listener failed to start.")

    return stop_event, discovery_thread

def stop_discovery_listener(stop_event, discovery_thread):
    stop_event.set()
    discovery_thread.join()