# Firmware do LUMEN

*[Read this in English](README.md)*

Filtro DNS plug and play para a família, focado em bloquear pornografia.
Roda 100% local num **Waveshare ESP32-S3-ETH** (ESP32-S3R8, 16 MB flash,
8 MB PSRAM octal, Ethernet W5500). Sem servidor próprio, sem nuvem.

Licença: GPL-3.0-or-later (ver [`LICENSE`](../LICENSE)). Para gravar na sua placa, siga as [docs](https://projetolumen.org/pt/docs/flash/).

## O que já funciona

| Camada | Como |
|---|---|
| Lista local | Hashes de 64 bits (FNV-1a + finalizador splitmix) ordenados na PSRAM, busca binária. Casa o domínio e todos os sufixos (`cdn.x.site.com` pega `site.com`, `.xxx` pega o TLD inteiro). |
| Listas públicas | Baixadas pelo próprio device por HTTPS (bundle de CAs do ESP-IDF): HaGeZi NSFW, OISD NSFW, StevenBlack porn-only e HaGeZi DoH/VPN/proxy bypass. Atualiza a cada 24 h (configurável). Dedup entre listas, teto de 760 mil hashes. A HaGeZi vem do GitLab do autor, com o outro espelho oficial dele (`hagezi-mirror.dnsbunker.org`) de reserva. Antes de baixar, a lista atual fica guardada; se uma lista falhar, o painel avisa, as outras são atualizadas, tudo o que já estava bloqueado continua bloqueado e o LUMEN tenta de novo em 1, 2, 4 h, até 24 h. Se a antiga e a nova não couberem juntas, a anterior fica inteira. |
| Offline first | Lista salva numa partição de 6 MB da flash com CRC. No boot já filtra com a cópia salva, antes de qualquer rede. |
| Upstream filtrado | Cloudflare Families, CleanBrowsing Family/Adult ou AdGuard Family, sempre por DoH com certificado conferido. Última saída: se todos os filtros familiares ficarem mudos por mais de 20 s, um DNS comum (Cloudflare ou Google, também por DoH) mantém a casa online até um deles voltar. As listas da placa, o SafeSearch e o anti contorno continuam, e o painel e a luz avisam. Sem nenhuma lista na placa, os sites não abrem. Resposta da internet apontando para a rede local é recusada (DNS rebinding), também quando o endereço vem como dica em registro HTTPS ou dentro de um IPv6. |
| SafeSearch forçado | Google (todos os ccTLDs), YouTube (restrict), Bing (strict), DuckDuckGo (safe), respondendo CNAME + A. |
| Anti contorno | NXDOMAIN para canário de DoH do Firefox, iCloud Private Relay e resolvers DoH conhecidos, mais a lista HaGeZi de DoH/VPN/proxy. |
| Painel local | `http://lumen.local` (mDNS) ou `http://lumen.lan` pelo próprio DNS. PIN de 6 a 12 dígitos e código de recuperação, sessão com cookie HttpOnly/SameSite, anti CSRF, Host conferido em toda rota. A cada 3 PINs errados, 5 minutos de espera, e tirar da tomada não zera a conta. Trocar o PIN pede o PIN atual, mesmo com o painel aberto. Sem PIN, só a versão e o tempo de espera aparecem. |
| Primeiro acesso | LUMEN novo não tem PIN: quem abre o painel cai num assistente que cria o PIN, mostra o código de recuperação uma vez, fixa o IP e pergunta o perfil. O PIN só pode ser criado nos primeiros 30 minutos depois de ligar na tomada. BOOT por 10 s apaga o PIN e os computadores pareados, volta ao IP automático e reabre o assistente. As listas da família ficam. Nenhum segredo vai para o log serial. |
| Ajustes do usuário | Lista "sempre liberar" e "sempre bloquear" (bloquear a plataforma inteira, ex. `tiktok.com`). |
| Computadores | Código de uso único no painel liga o app do Windows. A conversa vai por UDP 5453 com AES-256-GCM (`main/pair.c`). Até 8 computadores. Desde o app 0.1.7, ele informa versão e nome do PC, e a aba Aparelho mostra quem está ligado. Desde o 0.1.9, um pacote gravado e repetido por outra máquina não faz o PC parecer ligado. |
| OTA pronto | Partições A/B e rollback ligados. A partir da 0.1.16, uma atualização só entra se estiver assinada com a mesma chave RSA-3072 do firmware em uso, e nunca se a versão não for maior. A conferência é por software: o Secure Boot está desligado e nenhum eFuse é gravado, então quem tem a placa na mão ainda grava o que quiser pelo USB. |

Ordem de decisão: `lumen.local` → anti contorno → listas públicas → sempre
bloquear (menos o que estiver em "sempre liberar") → SafeSearch → upstream
filtrado. "Sempre liberar" nunca abre o que as listas públicas bloqueiam.

O endereço do site (documentação e guia das plataformas) fica numa constante só, `DOCS`, em
`firmware/main/web/index.html`. Vazia, os links para ela não aparecem.

## Estrutura

```
firmware/                      projeto ESP-IDF 5.4
  components/lumen_core/       lógica portátil (sem ESP-IDF): hash, sets, parser de listas, DNS, política
  main/                        Ethernet W5500, servidor DNS, atualizador, NVS/PIN, painel web
  partitions.csv               nvs | ota_0 3 MB | ota_1 3 MB | blocklist 6 MB
test/                          testes no PC
  test_core.c                  checagens unitárias do core (ASan + UBSan)
  test_blocklist.c             blocklist.c do firmware com flash e internet que falham
  list_check.c                 roda o parser contra listas reais e testa domínios
  dns_e2e.c + *.py             o dns_server.c do firmware rodando no Linux contra upstreams falsos
  qemu/                        firmware inteiro num ESP32-S3 emulado, contra uma internet falsa
```

## Compilar

```bash
# ESP-IDF v5.4.x instalado
cd firmware
idf.py set-target esp32s3
idf.py build                              # gera build/lumen_dns.bin sem assinatura

# assine com a sua chave (crie uma vez e guarde uma cópia: as próximas atualizações precisam dela)
espsecure.py generate_signing_key --version 2 --scheme rsa3072 minha-chave.pem
espsecure.py sign_data --keyfile minha-chave.pem --version 2 build/lumen_dns.bin

# grave. Windows: COM3 etc.
cd build && esptool.py --chip esp32s3 -p /dev/ttyACM0 write_flash @flash_args
```

Sem assinatura, a placa reinicia sem parar: o firmware não roda assim, porque a chave da própria
assinatura é a que ele usa para conferir as atualizações. Uma placa gravada com a sua chave aceita
atualizações assinadas por você e recusa as oficiais. Para voltar, grave o arquivo oficial pelo USB.

O componente mDNS vem direto do GitHub (`espressif/esp-protocols`, tag
`mdns-v1.8.2`), então o build não depende do registry da Espressif.

## Testes no PC

```bash
cd test
make run                                  # unitários do core e da lista
pip install dnspython && make e2e         # servidor DNS real contra upstreams falsos
make list_check && ./list_check hagezi.txt stevenblack.txt -- pornhub.com wikipedia.org
```

O firmware inteiro também roda emulado (QEMU da Espressif com `esp32s3`, em `$QEMU`):

```bash
cd test/qemu && ./run.sh build && ./all.sh   # uns 10 minutos, 5 são a espera do PIN
```

O emulador não tem W5500, LED nem botão. Esses três só dá para testar na placa.

## Limitações conhecidas (v0)

- DNS não enxerga dentro de plataformas (Reddit, X, Telegram). Saída: bloquear a plataforma inteira em "sempre bloquear".
- DoH com IP fixo (ex. `8.8.8.8:443`) e VPNs por IP passam por DNS. Bloqueio real exige regra no roteador; fica no roadmap do modo roteador.
- Dados móveis só com o perfil DNS no celular, que ainda não é assinado.
- O painel é HTTP: quem já está na rede e intercepta o tráfego enxerga o PIN digitado.
- Rede com IPv6 dado pelo roteador pode desviar do LUMEN; desligue o DNS por IPv6 no roteador.

## Atualização pelo painel (GitHub Releases)

O aparelho consulta `https://api.github.com/repos/cassiodeveloper/lumen/releases/latest`
(constante `LUMEN_GITHUB_REPO` em `firmware/main/lumen.h`) ao ligar, a cada 12 h e ao abrir
a tela Aparelho. Para publicar uma versão: tag `vX.Y.Z` igual ao `PROJECT_VER` e um asset
cujo nome termine em `-app-ota.bin`. O mesmo release leva o app Windows; a placa ignora os outros arquivos. O botão "Atualizar" só fica ativo quando a tag é maior
que a versão gravada. O firmware recusa imagens de outro projeto, sem assinatura válida ou que não sejam mais novas que a versão em uso.
Os dois arquivos do release, `-app-ota.bin` e `-full.bin`, precisam estar assinados com a chave oficial, que não fica neste repositório.

Depois da primeira atualização pelo botão, a placa pode estar rodando do segundo espaço (`0x320000`). Nesse caso,
gravar o `-app-ota.bin` em `0x20000` pelo cabo não troca a versão em uso: apague antes a escolha de partida
(`esptool.py erase_region 0xf000 0x2000`) ou use o botão. PIN e ajustes ficam.
