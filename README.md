# pep-dna

## Quick Start

**1. Install Dependencies**
```bash
sudo apt update
sudo apt install build-essential make automake autoconf linux-headers-$(uname -r)
```

**2. Build and Install**
```bash
./configure
make all
sudo -E make install
```

**3. Setup pepdna at the router**

```
sudo iptables -t mangle -N DIVERT
sudo iptables -t mangle -A PREROUTING -p tcp -m socket -j DIVERT
sudo iptables -t mangle -A DIVERT -j MARK --set-mark 1
sudo iptables -t mangle -A DIVERT -j ACCEPT

sudo ip rule add fwmark 1 lookup 100
sudo ip route add local 0.0.0.0/0 dev lo table 100

# Match one destination port with --dport, or multiple ports with
# -m multiport --dports. The proxy listens on port 9999.
# Single port:
# sudo iptables -t mangle -A PREROUTING -p tcp --dport 8080 -j TPROXY --tproxy-mark 1 --on-port 9999
# Multiple ports:
sudo iptables -t mangle -A PREROUTING -p tcp -m multiport --dports 5000,5001 -j TPROXY --tproxy-mark 1 --on-port 9999


# Set sysctl variables to allow full transparency
sudo sysctl -w net.ipv4.conf.all.route_localnet=1
sudo sysctl -w net.ipv4.ip_forward=1
sudo sysctl -w net.ipv4.ip_nonlocal_bind=1
sudo sysctl -w net.ipv4.conf.all.forwarding=1

# Load PEP-DNA in TCP2MINIP mode
echo "Loading pepdna at the router"
sudo modprobe pepdna port=9999 mode=0

sleep 1
```
