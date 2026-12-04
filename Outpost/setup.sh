cat &lt;&lt; 'EOF' &gt; vyos\_setup.sh 
#!/bin/vbash 
# ============================================================================== #
VYOS\_SETUP.SH — Outpost VyOS 1.4.0 Router Hardening &amp; Credential Rotation 
# ============================================================================== 
if [[ "$(id -u)" -ne 0 ]];  then 
    echo "ERROR: Run this script with sudo: sudo ./vyos\_setup.sh" 
    exit 1 
fi
if [[ "$(id -g -n)" != "vyattacfg" ]]; then 
    exec sg vyattacfg -c "/bin/vbash $(readlink -f "$0") $\*" 
fi 
source /opt/vyatta/etc/functions/script-template 

echo "==================================================================" 
echo " OUTPOST — VYOS 1.4.0 HARDENING &amp; CREDENTIAL ROTATION" 
echo "==================================================================" 

# 1\. Backup existing boot configuration before making any changes
cp /config/config.boot /config/pre\_hardening\_config.boot 
chmod 600 /config/pre\_hardening\_config.boot echo"
[+] Backed up initial config -&gt; /config/pre\_hardening\_config.boot" 

# 2\. Auto-detect WAN interface 
DETECTED\_WAN=$(ip -o -4 addr show | awk '/172\\.31\\./ {print $2; exit}') 
WAN\_IF="${DETECTED\_WAN:-eth0}" 
read -rp "Confirm WAN (external) interface [${WAN\_IF}]: " USER\_WAN 
WAN\_IF="${USER\_WAN:-$WAN\_IF}" 

# 3\. Rotate 'vyos' password (prevents vyos:vyos Nyan Cat defacement) 
while true; do 
  read -rsp "Enter NEW strong password for 'vyos' user: " VYOS\_PASS 
  echo 
  read -rsp "Confirm NEW password for 'vyos' user: " VYOS\_PASS\_CONFIRM 
  echo
  if [[ -n "$VYOS\_PASS" &amp;&amp; "$VYOS\_PASS" == "$VYOS\_PASS\_CONFIRM" ]]; then 
  break 
  fi 
  echo "[!] Passwords did not match or were empty. Try again." 
done 

# 4\. Rotate Linux 'root' password 
while true; do 
    read -rsp "Enter NEW strong password for 'root' user: " ROOT\_PASS 
    echo 
    read -rsp "Confirm NEW password for 'root' user: " ROOT\_PASS\_CONFIRM 
    echo 
    if [[ -n "$ROOT\_PASS" &amp;&amp; "$ROOT\_PASS" == "$ROOT\_PASS\_CONFIRM" ]]; then 
        break 
    fi 
    echo "[!] Passwords did not match or were empty. Try again." 
done 
echo "root:${ROOT\_PASS}" | chpasswd 
echo "[+] Rotated local root password." 

configure

set system login user vyos authentication plaintext-password "${VYOS\_PASS}" 

echo "[\*] Checking existing VyOS login users..." 
run show configuration commands | grep "system login user" || true

set system login banner pre-login "Authorized Blue Team Access Only." 
set system login banner post-login "Outpost VyOS Perimeter Router Hardened." 

# Lock SSH strictly to the internal Workstation gateway IP (172.17.0.1)
delete service ssh listen-address 2&gt;/dev/null || true 
set service ssh listen-address '172.17.0.1' 
set service ssh disable-host-validation 
set service ssh ciphers 'aes256-gcm@openssh.com' 
set service ssh ciphers 'chacha20-poly1305@openssh.com' 
# Disable unnecessary / risky router services 
delete service telnet 2&gt;/dev/null || true 
delete service https 2&gt;/dev/null || true 
delete service lldp 2&gt;/dev/null || true 
delete service cdp 2&gt;/dev/null || true 
# Kernel network hardening 
set firewall all-ping enable 
set firewall broadcast-ping disable 
set firewall ip-src-route disable 
set firewall receive-redirects disable 
set firewall send-redirects disable 
set firewall source-validation loose 
set firewall syn-cookies enable 

# Configure NTP against 2022 AD (.100) and Debian Splunk (.20) 
delete system ntp server 2&gt;/dev/null || true 
set system ntp server 172.20.240.100 
set system ntp server 172.20.240.20 

# Forward Syslog to Debian Splunk (172.20.240.20)
set system syslog host 172.20.240.20 facility all level info 

# Protect router control plane (WAN -&gt; LOCAL) without touching transit forwarding 
set firewall ipv4 name WAN-TO-LOCAL default-action drop 
set firewall ipv4 name WAN-TO-LOCAL rule 10 action accept 
set firewall ipv4 name WAN-TO-LOCAL rule 10 state established 
set firewall ipv4 name WAN-TO-LOCAL rule 10 state related 
set firewall ipv4 name WAN-TO-LOCAL rule 20 action drop 
set firewall ipv4 name WAN-TO-LOCAL rule 20 state invalid 
set firewall ipv4 name WAN-TO-LOCAL rule 30 action accept 
set firewall ipv4 name WAN-TO-LOCAL rule 30 protocol icmp 

set firewall ipv4 input filter rule 10 action jump 
set firewall ipv4 input filter rule 10 inbound-interface name "${WAN\_IF}" 
set firewall ipv4 input filter rule 10 jump-target WAN-TO-LOCAL 

commit 
save 
exit 

cp /config/config.boot /config/post\_hardening\_config.boot 
chmod 600 /config/post\_hardening\_config.boot 
echo "[+] Outpost hardening complete! Clean snapshot saved to /config/post\_hardening\_config.boot" EOF
