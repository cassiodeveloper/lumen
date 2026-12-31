# LUMEN para Windows 0.1.10

*[Read this in English](README.md)*

Serviço do Windows que filtra o DNS do próprio computador. GPL-3.0-or-later.

- `core/`: listas, política e servidor DNS. Roda e é testado em qualquer sistema.
- `cmd/lumen/`: serviço, instalador e proteções do Windows.

## O que ele faz

1. Servidor DNS em `127.0.0.1` (ou `127.0.0.53` se a porta estiver ocupada) com as mesmas listas do aparelho.
2. Em casa, pergunta ao LUMEN por um canal criptografado (UDP 5453). Fora, usa o DoH de família da CleanBrowsing e, se falhar, o da Cloudflare.
3. A cada 5 segundos confere o DNS de cada adaptador e volta para o LUMEN se alguém trocou.
4. Firewall: fecha as portas 53 e 853 para fora e a 443 dos DNS públicos conhecidos.
5. Desliga por política o DoH de Chrome, Edge, Brave, Vivaldi e Firefox. O navegador passa a dizer "gerenciado pela organização".
   No firewall, fecha também o DNS criptografado por IP dos serviços públicos conhecidos (Google, Cloudflare, Quad9, NextDNS e outros, IPv4 e IPv6; lista em cmd/lumen/doh.go).
6. Abre uma página de ajuda (branca, PT/EN, com crucifixo se "Sou católico" estiver ligado no painel) quando um site adulto é bloqueado, no máximo a cada 30 minutos.

7. VPN de trabalho funciona com o filtro ligado: o DNS da empresa só responde por nomes de dentro dela (endereço privado ou domínio da empresa). Listas adultas, SafeSearch e filtro familiar continuam valendo. VPN comercial e proxy da lista HaGeZi seguem bloqueados.

Se o serviço para, a internet do PC para junto. É de propósito: na dúvida, bloqueia. Se outro programa ocupar a porta 53 do computador, o LUMEN aponta o Windows para um endereço sem ninguém (`192.0.2.1` ou `100::1`), em vez de deixar o outro programa responder.

## Pareamento e rede de casa

- O painel gera um código de uso único, que vale 10 minutos. Dele saem o identificador do PC e duas chaves AES-256-GCM (PBKDF2), uma para cada sentido. O código nunca passa pela rede.
- A cada 20 segundos, em casa, o app diz ao LUMEN a própria versão e o nome do PC, dentro do canal criptografado. O painel mostra isso na aba Aparelho (firmware 0.1.13 ou mais novo; os antigos ignoram).
- `estado.json` guarda a chave e só SYSTEM e Administradores leem. O arquivo já nasce trancado.
- Na instalação, a rede de casa é salva pelo MAC do roteador. Em qualquer outra rede o app nem procura o LUMEN. A opção 4 troca a rede de casa, com confirmação.
- Resposta de DNS da internet que aponta para endereço da rede local é recusada (DNS rebinding), menos com VPN de trabalho ligada.

## Limites conhecidos

- Quem usa conta de administrador consegue desinstalar. A proteção de verdade pede conta padrão.
- Wi-Fi de hotel ou café com página de login pode não abrir a página.
- VPN de trabalho: se a rede da empresa bloquear o filtro familiar da internet, sites públicos não abrem com a VPN ligada. É o lado que bloqueia.
- VPN Always On da Microsoft com regra de nomes (NRPT) pode não achar nomes internos.
- WSL e máquinas virtuais têm rede própria e não são filtrados com garantia.
- VPN que funciona como extensão do navegador, se não estiver na lista, e Tor portátil não são barrados.
- Os bloqueios feitos à mão no painel valem no PC só em casa, até existir a sincronização.
- Precisa do firmware 0.1.12 ou mais novo. Sem o código, o PC segue protegido pelo filtro de rua, mas os bloqueios dele não aparecem no painel.
- A rede de casa é o MAC do roteador, que dá para copiar. Quem copiar só descobre que este PC tem um LUMEN: sem a chave, não consegue se passar por ele.

## Compilar e testar

    go test -race ./...
    LUMEN_LIVE=1 go test -run Live -v ./core
    LUMEN_IP=192.168.1.50 LUMEN_CODE=<código do painel> go test -run Board -v ./core   # contra uma placa
    cd cmd/lumen && go run github.com/tc-hib/go-winres@v0.3.3 simply --manifest cli --admin --arch amd64 --product-name LUMEN --file-description "LUMEN para Windows" --product-version 0.1.10 --file-version 0.1.10
    GOOS=windows GOARCH=amd64 CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o LUMEN-Windows.exe .

## Créditos

Versículos em português na página de ajuda: Bíblia Figueiredo, edição Toma e Lê (tomaele.com.br), trechos. Licença CC BY 4.0. Em inglês: Douay-Rheims, domínio público.
