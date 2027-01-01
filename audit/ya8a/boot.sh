#!/usr/bin/env bash
# ВРЕМЕННО, проверка Я, часть 8а: чистый облачный образ в QEMU, как маленький VPS (2 ядра, 2 ГБ). $1 — система, $2 — МБ памяти, XFS=1 — /opt на xfs.
set -eu
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils xfsprogs >/dev/null
sudo chmod 666 /dev/kvm
ub=https://cloud-images.ubuntu.com
case $1 in
  focal|jammy|noble) u=$ub/$1/current/$1-server-cloudimg-amd64.img ;;
  u2604) curl -fsSL "$ub/releases/streams/v1/com.ubuntu.cloud:released:download.json" -o streams.json      # имя выпуска — из списка образов, не по памяти
         n=$(python3 -c 'import json; p = json.load(open("streams.json"))["products"]; print(next(v["release"] for v in p.values() if v.get("version") == "26.04" and v.get("arch") == "amd64"))')
         echo "26.04 is $n"; u=$ub/$n/current/$n-server-cloudimg-amd64.img ;;
  bullseye) u=https://cloud.debian.org/images/cloud/bullseye/latest/debian-11-genericcloud-amd64.qcow2 ;;
  bookworm) u=https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2 ;;
  trixie) u=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2 ;;
  *) echo "no such system: $1"; exit 1 ;;
esac
curl -fsSL --retry 3 -o disk.img "$u"
qemu-img resize disk.img 20G >/dev/null
more=()
if [ "${XFS:-0}" = 1 ]; then truncate -s 6G opt.img; /usr/sbin/mkfs.xfs -q opt.img; more=(-drive file=opt.img,if=virtio,format=raw); fi
ssh-keygen -q -t ed25519 -N '' -f key
cat > user-data <<EOF
#cloud-config
disable_root: false
ssh_authorized_keys: ["$(cat key.pub)"]
users:
  - name: root
    ssh_authorized_keys: ["$(cat key.pub)"]
EOF
echo "instance-id: t1" > meta-data
cloud-localds seed.img user-data meta-data
nohup qemu-system-x86_64 -enable-kvm -cpu host -smp 2 -m "${2:-2048}" -drive file=disk.img,if=virtio -drive file=seed.img,if=virtio,format=raw "${more[@]}" \
  -nic user,model=virtio-net-pci,hostfwd=tcp::2222-:22 -display none -serial file:serial.log > qemu.log 2>&1 &
for _ in $(seq 100); do
  if ssh -i key -p 2222 -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o LogLevel=ERROR root@127.0.0.1 'cloud-init status --wait >/dev/null 2>&1; uname -r'; then
    if [ "${XFS:-0}" = 1 ]; then ssh -i key -p 2222 -o StrictHostKeyChecking=no -o LogLevel=ERROR root@127.0.0.1 'd=$(lsblk -rnpo NAME,FSTYPE | awk "\$2 == \"xfs\" {print \$1}"); echo "$d /opt xfs defaults 0 0" >>/etc/fstab; mount /opt; df -T /opt | tail -1'; fi
    exit 0
  fi
  sleep 3
done
tail -50 serial.log; exit 1
