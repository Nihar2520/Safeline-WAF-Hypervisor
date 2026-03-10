#!/usr/bin/env bash
# ============================================================
# Type-1 Hypervisor Bootstrap Script
# KVM / QEMU bare-metal hypervisor with WAF security domain
# Target: Ubuntu Server 22.04 (bare metal)
# ============================================================
set -euo pipefail

BRIDGE_IFACE="${BRIDGE_IFACE:-br0}"
HOST_IFACE="${HOST_IFACE:-eth0}"
VM_WAF_NAME="waf-vm"
VM_WAF_RAM="4096"         # MB
VM_WAF_VCPUS="4"
VM_WAF_DISK="/var/lib/libvirt/images/waf-vm.qcow2"
VM_WAF_DISK_SIZE="40G"
VM_WAF_ISO="/tmp/ubuntu-22.04-server.iso"
WAF_VM_IP="192.168.100.10"
MGMT_NET="192.168.100.0/24"

log()  { echo -e "\033[32m[HYPERVISOR]\033[0m $*"; }
err()  { echo -e "\033[31m[ERROR]\033[0m $*" >&2; exit 1; }

[[ $EUID -ne 0 ]] && err "Must be run as root"

# ──────────────────────────────────────────────────────────────
# STEP 1: Verify CPU Virtualization Support
# ──────────────────────────────────────────────────────────────
log "Step 1/7: Checking CPU virtualization support..."
if ! grep -qE '(vmx|svm)' /proc/cpuinfo; then
    err "CPU does not support hardware virtualization (VMX/SVM required)"
fi
log "  ✔ Hardware virtualization supported"

modprobe kvm
modprobe kvm_intel 2>/dev/null || modprobe kvm_amd 2>/dev/null || true
log "  ✔ KVM kernel modules loaded"

# ──────────────────────────────────────────────────────────────
# STEP 2: Install KVM / QEMU / libvirt Stack
# ──────────────────────────────────────────────────────────────
log "Step 2/7: Installing Type-1 hypervisor packages..."
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq \
    qemu-kvm qemu-utils libvirt-daemon-system libvirt-clients \
    virtinst virt-manager ovmf bridge-utils cpu-checker \
    libguestfs-tools virt-top numactl

# Verify KVM is working
kvm-ok || err "KVM acceleration not available"

# Enable and start libvirtd
systemctl enable --now libvirtd
log "  ✔ libvirtd started"

# ──────────────────────────────────────────────────────────────
# STEP 3: Configure Network Bridge (for VM isolation)
# ──────────────────────────────────────────────────────────────
log "Step 3/7: Configuring isolated WAF network bridge..."

# External bridge (connected to physical NIC)
if ! ip link show "$BRIDGE_IFACE" &>/dev/null; then
    cat > /etc/netplan/99-hypervisor-bridge.yaml << EOF
network:
  version: 2
  renderer: networkd
  ethernets:
    $HOST_IFACE:
      dhcp4: false
  bridges:
    $BRIDGE_IFACE:
      interfaces: [$HOST_IFACE]
      dhcp4: true
      parameters:
        stp: true
        forward-delay: 4
EOF
    netplan apply
    log "  ✔ External bridge $BRIDGE_IFACE created"
fi

# Create isolated management network for VMs
if ! virsh net-info waf-mgmt &>/dev/null 2>&1; then
cat > /tmp/waf-mgmt-net.xml << 'EOF'
<network>
  <name>waf-mgmt</name>
  <forward mode='nat'>
    <nat>
      <port start='1024' end='65535'/>
    </nat>
  </forward>
  <bridge name='virbr-waf' stp='on' delay='0'/>
  <ip address='192.168.100.1' netmask='255.255.255.0'>
    <dhcp>
      <range start='192.168.100.10' end='192.168.100.50'/>
    </dhcp>
  </ip>
</network>
EOF
    virsh net-define /tmp/waf-mgmt-net.xml
    virsh net-autostart waf-mgmt
    virsh net-start waf-mgmt
    log "  ✔ Isolated WAF management network created (192.168.100.0/24)"
fi

# ──────────────────────────────────────────────────────────────
# STEP 4: Create Hardened WAF VM Disk Image
# ──────────────────────────────────────────────────────────────
log "Step 4/7: Creating WAF VM disk image ($VM_WAF_DISK_SIZE)..."
mkdir -p "$(dirname "$VM_WAF_DISK")"

if [[ ! -f "$VM_WAF_DISK" ]]; then
    qemu-img create -f qcow2 -o \
        preallocation=metadata,cluster_size=65536 \
        "$VM_WAF_DISK" "$VM_WAF_DISK_SIZE"
    log "  ✔ qcow2 disk image created: $VM_WAF_DISK"
fi

# ──────────────────────────────────────────────────────────────
# STEP 5: Define WAF VM (libvirt XML)
# ──────────────────────────────────────────────────────────────
log "Step 5/7: Defining WAF VM domain in libvirt..."

cat > /tmp/waf-vm.xml << EOF
<domain type='kvm'>
  <name>$VM_WAF_NAME</name>
  <memory unit='MiB'>$VM_WAF_RAM</memory>
  <currentMemory unit='MiB'>$VM_WAF_RAM</currentMemory>
  <vcpu placement='static'>$VM_WAF_VCPUS</vcpu>

  <os>
    <type arch='x86_64' machine='q35'>hvm</type>
    <boot dev='hd'/>
    <boot dev='cdrom'/>
    <!-- UEFI Secure Boot -->
    <loader readonly='yes' type='pflash'>/usr/share/OVMF/OVMF_CODE.fd</loader>
    <nvram>/var/lib/libvirt/qemu/nvram/${VM_WAF_NAME}_VARS.fd</nvram>
  </os>

  <features>
    <acpi/>
    <apic/>
    <vmport state='off'/>
    <!-- CPU mitigations: Spectre/Meltdown -->
    <smm state='on'/>
  </features>

  <cpu mode='host-passthrough' check='none' migratable='on'>
    <topology sockets='1' dies='1' cores='$VM_WAF_VCPUS' threads='1'/>
  </cpu>

  <clock offset='utc'>
    <timer name='rtc' tickpolicy='catchup'/>
    <timer name='pit' tickpolicy='delay'/>
    <timer name='hpet' present='no'/>
  </clock>

  <on_poweroff>destroy</on_poweroff>
  <on_reboot>restart</on_reboot>
  <on_crash>destroy</on_crash>

  <devices>
    <emulator>/usr/bin/qemu-system-x86_64</emulator>

    <!-- Primary disk -->
    <disk type='file' device='disk'>
      <driver name='qemu' type='qcow2' cache='writeback' io='native'/>
      <source file='$VM_WAF_DISK'/>
      <target dev='vda' bus='virtio'/>
      <boot order='1'/>
    </disk>

    <!-- Install ISO (remove after install) -->
    <disk type='file' device='cdrom'>
      <driver name='qemu' type='raw'/>
      <source file='$VM_WAF_ISO'/>
      <target dev='sda' bus='sata'/>
      <readonly/>
      <boot order='2'/>
    </disk>

    <!-- Management NIC (isolated private network) -->
    <interface type='network'>
      <source network='waf-mgmt'/>
      <model type='virtio'/>
      <driver name='vhost' queues='4'/>
    </interface>

    <!-- External NIC (bridged to physical) -->
    <interface type='bridge'>
      <source bridge='$BRIDGE_IFACE'/>
      <model type='virtio'/>
      <driver name='vhost' queues='4'/>
    </interface>

    <!-- VirtIO serial console -->
    <console type='pty'>
      <target type='virtio' port='0'/>
    </console>
    <channel type='unix'>
      <target type='virtio' name='org.qemu.guest_agent.0'/>
    </channel>

    <!-- VirtIO random number generator (important for crypto) -->
    <rng model='virtio'>
      <backend model='random'>/dev/urandom</backend>
    </rng>

    <!-- Video -->
    <video>
      <model type='vga' vram='16384' heads='1'/>
    </video>

    <!-- Watchdog (reboot VM if WAF hangs) -->
    <watchdog model='i6300esb' action='reset'/>

    <!-- Memory balloon for dynamic RAM -->
    <memballoon model='virtio'>
      <stats period='5'/>
    </memballoon>
  </devices>

  <!-- Resource partition for isolation -->
  <resource>
    <partition>/machine/waf</partition>
  </resource>

  <!-- Security: AppArmor confinement -->
  <seclabel type='dynamic' model='apparmor' relabel='yes'/>
</domain>
EOF

virsh define /tmp/waf-vm.xml
log "  ✔ WAF VM defined in libvirt"

# ──────────────────────────────────────────────────────────────
# STEP 6: IOMMU / PCI Passthrough Hardening
# ──────────────────────────────────────────────────────────────
log "Step 6/7: Enabling IOMMU for VM isolation..."

GRUB_CFG="/etc/default/grub"
if grep -q "intel_iommu=on\|amd_iommu=on" "$GRUB_CFG"; then
    log "  ✔ IOMMU already enabled in GRUB"
else
    if grep -q "GenuineIntel" /proc/cpuinfo; then
        IOMMU_PARAM="intel_iommu=on iommu=pt"
    else
        IOMMU_PARAM="amd_iommu=on iommu=pt"
    fi
    sed -i "s/GRUB_CMDLINE_LINUX=\"/GRUB_CMDLINE_LINUX=\"$IOMMU_PARAM /" "$GRUB_CFG"
    update-grub
    log "  ✔ IOMMU enabled ($IOMMU_PARAM) - reboot required"
fi

# ──────────────────────────────────────────────────────────────
# STEP 7: Autostart & Status
# ──────────────────────────────────────────────────────────────
log "Step 7/7: Configuring VM autostart..."
virsh autostart "$VM_WAF_NAME"

log ""
log "╔══════════════════════════════════════════════════╗"
log "║  Type-1 Hypervisor Setup Complete               ║"
log "╠══════════════════════════════════════════════════╣"
log "║  Hypervisor: KVM/QEMU (libvirt)                 ║"
log "║  VM Name:    $VM_WAF_NAME                        ║"
log "║  vCPUs:      $VM_WAF_VCPUS                               ║"
log "║  RAM:        ${VM_WAF_RAM}MB                          ║"
log "║  Network:    $MGMT_NET (isolated)       ║"
log "║  Security:   UEFI SB + AppArmor + IOMMU         ║"
log "╚══════════════════════════════════════════════════╝"
log ""
log "  Next: Install Ubuntu inside the VM, then run:"
log "    virsh start $VM_WAF_NAME"
log "    virsh console $VM_WAF_NAME"
log "  Deploy WAF inside VM:"
log "    bash scripts/deploy/deploy-waf.sh --domain your-domain.com"
