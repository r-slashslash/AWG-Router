# Стенд «ядро старее репозитория» (доп. задача владельца 2026-12-21): самый старый облачный образ Debian 13 в QEMU с KVM.
# Его ядро — с выхода образа, а Debian хранит заголовки только своих нынешних ядер: как сервер, который давно не перезагружали.
set -eu
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils >/dev/null
sudo chmod 666 /dev/kvm
rel=${REL:-trixie}; num=${NUM:-13}
base=https://cloud.debian.org/images/cloud/$rel
d=$(curl -fsSL "$base/" | grep -oE '"[0-9]{8}-[0-9]{4}/"' | tr -d '"/' | sort | head -1)
echo "image: $d"
curl -fsSL -o disk.img "$base/$d/debian-$num-genericcloud-amd64-$d.qcow2"
qemu-img resize disk.img 20G >/dev/null
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
disable_root: false
ssh_authorized_keys: ["$(cat key.pub)"]
users:
  - name: root
    ssh_authorized_keys: ["$(cat key.pub)"]
EOF
echo "instance-id: k1" > meta-data
cloud-localds seed.img user-data meta-data
nohup qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 4096 -drive file=disk.img,if=virtio -drive file=seed.img,if=virtio,format=raw \
  -nic user,model=virtio-net-pci,hostfwd=tcp::2222-:22 -display none -serial file:serial.log > qemu.log 2>&1 &
bash audit/kold/up.sh
