set -eu
sudo apt-get update -qq
sudo apt-get install -y -qq qemu-system-x86 qemu-utils cloud-image-utils >/dev/null
sudo chmod 666 /dev/kvm
case $1 in
  focal|jammy|noble|resolute) u=https://cloud-images.ubuntu.com/$1/current/$1-server-cloudimg-amd64.img ;;
  bullseye) u=https://cloud.debian.org/images/cloud/bullseye/latest/debian-11-genericcloud-amd64.qcow2 ;;
  bookworm) u=https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2 ;;
  trixie) u=https://cloud.debian.org/images/cloud/trixie/latest/debian-13-genericcloud-amd64.qcow2 ;;
esac
curl -fsSL -o disk.img "$u"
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
echo "instance-id: t1" > meta-data
cloud-localds seed.img user-data meta-data
nohup qemu-system-x86_64 -enable-kvm -cpu host -smp 4 -m 8192 -drive file=disk.img,if=virtio -drive file=seed.img,if=virtio,format=raw \
  -nic user,model=virtio-net-pci,hostfwd=tcp::2222-:22 -display none -serial file:serial.log > qemu.log 2>&1 &
for i in $(seq 90); do
  if ssh -i key -p 2222 -o StrictHostKeyChecking=no -o ConnectTimeout=3 -o LogLevel=ERROR root@127.0.0.1 'cloud-init status --wait >/dev/null 2>&1; uname -r' ; then exit 0; fi
  sleep 3
done
tail -50 serial.log; exit 1
