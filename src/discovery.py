# Need to allow the SecureDrop to discover others clients on the same network. This can be done by broadcasting a message to the local network and listening for responses from other clients. And We gonna be use UDP for broadcasting and listening for responses.
# Allows all iPv4 network interfaces rather than only your own computers 
import socket
import time
import psutil

DISCOVERY_PORT = 5051 #
DISCOVERY_MESSAGE = b"SECUREDROP_DISCOVERY" # message to broadcast for discovery

#listen for discovery messages from other clients on the network
def listen_for_discovery():
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as server: #this is a UDP socket
        server.bind(("0.0.0.0", DISCOVERY_PORT)) # set the socket to listen on all interfaces and the discovery port

        print(f"Listening for discovery messages on port {DISCOVERY_PORT}...")

        while True:
            message, address = server.recvfrom(4096) #receive message from any address

            if message == DISCOVERY_MESSAGE:
                print(f"SecureDrop client discovered {address[0]}")
                server.sendto(b"SECUREDROP_ONLINE", address)


# sends a discovery message to the local network and waits for responses from other clients

def discover_peers(timeout=3):
    peers = set() #set to store unique peers

    local_ips = get_local_ip_addresses() #get local IP addresses to avoid adding self to the list of peers

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client: #
        client.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1) #allow broadcasting

        #send discovery message to the local network
        for broadcast_address in get_broadcast_addresses():
            try:
                client.sendto(
                    DISCOVERY_MESSAGE,
                    (broadcast_address, DISCOVERY_PORT)
                )
            except OSError as error:
                print(f"Briadcast failed on {broadcast}: {error}")

        deadline = time.monotonic() + timeout #set a deadline for waiting for responses

        while time.monotonic() < deadline:
            client.settimeout(deadline - time.monotonic()) #set timeout for receiving responses

            try: 
                message, address = client.recvfrom(1024) #receive message from any address

                if message == b"SECUREDROP_ONLINE":
                    if address[0] not in local_ips:  #prevent adding self to the list of peers
                        peers.add(address[0])
            
            except socket.timeout:
                break
    
    return list(peers)

def get_broadcast_addresses():
    addresses = set() #set to store unique broadcast addresses

    for interface, addrs in psutil.net_if_addrs().items(): #get network interfaces and their addresses
        for connection in addrs:
            if connection.family == socket.AF_INET:
                if connection.broadcast:
                    addresses.add(connection.broadcast) #stores addresses without duplicates
    
    return list(addresses)

def get_local_ip_addresses():
    addresses = set() #set to store unique local IP addresses

    for interface, addrs in psutil.net_if_addrs().items(): #get network interfaces and their addresses
        for connection in addrs:
            if connection.family == socket.AF_INET:
                addresses.add(connection.address) #stores addresses without duplicates
    
    return addresses