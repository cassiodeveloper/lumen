#!/bin/bash
# Builds the test image and boots it. usage: run.sh build | boot | wipe | hold
cd "$(dirname "$0")"; FW=../../firmware; B=$FW/build_qemu
case $1 in
build)
  mkdir -p certs state
  if [ ! -f certs/ca.pem ]; then
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -days 3650 -subj "/CN=LUMEN test CA" -keyout certs/ca.key -out certs/ca.pem 2>/dev/null
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -subj "/CN=t" -keyout certs/srv.key -out certs/srv.csr 2>/dev/null
    printf 'subjectAltName=DNS:family.cloudflare-dns.com,DNS:cloudflare-dns.com,DNS:doh.cleanbrowsing.org,DNS:raw.githubusercontent.com,DNS:gitlab.com,DNS:hagezi-mirror.dnsbunker.org,DNS:nsfw.oisd.nl,DNS:api.github.com,DNS:github.com,DNS:release-assets.githubusercontent.com' > certs/ext
    openssl x509 -req -in certs/srv.csr -CA certs/ca.pem -CAkey certs/ca.key -CAcreateserial -days 3650 -extfile certs/ext -out certs/srv.pem 2>/dev/null
    printf 'subjectAltName=DNS:evil.example' > certs/ext2
    openssl x509 -req -in certs/srv.csr -CA certs/ca.pem -CAkey certs/ca.key -CAcreateserial -days 3650 -extfile certs/ext2 -out certs/bad.pem 2>/dev/null
  fi
  for k in sign other; do [ -f certs/$k.pem ] || python -m espsecure generate_signing_key --version 2 --scheme rsa3072 certs/$k.pem; done
  (cd $FW && idf.py -B build_qemu -DSDKCONFIG=build_qemu/sdkconfig -DSDKCONFIG_DEFAULTS="sdkconfig.defaults;../test/qemu/sdkconfig.qemu" build) ;;
wipe)
  (cd $B && python -m esptool --chip esp32s3 merge_bin --fill-flash-size 16MB -o qemu.bin @flash_args) ;;
hold)   # board off: the next start finds BOOT held, once
  printf BOOTHELD | dd of=$B/qemu.bin bs=1 seek=$((0x1F000)) conv=notrunc status=none ;;
boot)
  exec ${QEMU:-qemu-system-xtensa} -nographic -machine esp32s3 -m 8M \
    -global driver=ssi_psram,property=is_octal,value=true -drive file=$B/qemu.bin,if=mtd,format=raw \
    -nic "user,model=open_eth,net=1.1.1.0/24,host=1.1.1.2,dns=1.1.1.4,dhcpstart=1.1.1.20,hostfwd=tcp:127.0.0.1:8080-:80,hostfwd=udp:127.0.0.1:15353-:53,hostfwd=tcp:127.0.0.1:15353-:53,hostfwd=udp:127.0.0.1:5453-:5453,guestfwd=tcp:1.1.1.3:443-cmd:nc 127.0.0.1 8443,guestfwd=tcp:1.1.1.1:443-cmd:nc 127.0.0.1 8443,guestfwd=tcp:1.1.1.5:443-cmd:nc 127.0.0.1 8443" ;;
esac
