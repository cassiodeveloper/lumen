# LUMEN

Filtro de DNS que bloqueia pornografia na casa inteira. Site: [projetolumen.org/device](https://projetolumen.org/device/) · Documentação: [projetolumen.org/pt/docs](https://projetolumen.org/pt/docs/)

*[Read this in English](README.md)*

## Encontrou um bug? Reporte aqui

Leva uns 5 minutos. Cada bug contado aqui vira uma casa a mais protegida.

### 1. Veja se já tem solução

Abra [Resolver problemas](https://projetolumen.org/pt/docs/troubleshooting/). Os casos mais comuns estão lá, com o passo a passo.

Alguns casos se resolvem em outro lugar:

- **Um site adulto abriu:** siga [este passo a passo](https://projetolumen.org/pt/docs/troubleshooting/#leak). Quase sempre o aparelho estava fora do LUMEN, ou o site ainda não entrou nas listas públicas.
- **Um site bom foi bloqueado:** a correção é [na lista pública](https://projetolumen.org/pt/docs/troubleshooting/#false-positive) que bloqueou.

### 2. Veja se alguém já reportou

Procure nos [bugs abertos](https://github.com/cassiodeveloper/lumen/issues). Achou o seu? Comente lá o que acontece na sua casa.

### 3. Anote quatro coisas

1. **A versão.** No painel do LUMEN (`http://lumen.local`), abra **Aparelho**. A versão do firmware está lá, e a do app do Windows também.
2. **A cor da luz** do LUMEN na hora do problema.
3. **O que você fez**, passo por passo, até o problema aparecer.
4. **O que apareceu** e o que você esperava ver. Se deu mensagem de erro, copie o texto.

### 4. Apague o que é seu

**Tudo o que você escrever aqui é público, junto com o seu nome de usuário do GitHub.** Antes de enviar, tire do texto e das imagens:

- o PIN e o código de recuperação;
- o código e o QR de ligar computador ou celular;
- nomes de sites bloqueados e o seu histórico;
- nome da rede Wi-Fi, nomes de pessoas e de computadores.

A tela **Início** do painel mostra os últimos sites bloqueados. Corte essa parte da imagem.

### 5. Envie

1. Entre no GitHub. Não tem conta? [Crie uma grátis](https://github.com/signup). Pode usar um apelido.
2. Abra o [formulário de bug](https://github.com/cassiodeveloper/lumen/issues/new?template=bug-pt-BR.yml).
3. Preencha e clique no botão verde para enviar.

Se faltar alguma informação, a pergunta chega pela própria página do bug. O GitHub avisa por e-mail.

## Achou uma falha de segurança?

Se dá para burlar o filtro, descobrir o PIN ou entrar no LUMEN de outra pessoa, **não abra um bug público**. Use o [aviso privado](https://github.com/cassiodeveloper/lumen/security/advisories/new), que só quem mantém o projeto consegue ler. O GitHub pede ao menos um CWE, o código do tipo de falha. Na dúvida, use **CWE-693** se o filtro foi burlado, ou **CWE-287** se envolve o PIN ou o acesso ao painel. Se precisar, a gente corrige depois.

## O que tem neste repositório

| Pasta | O que é |
|---|---|
| [`firmware/`](firmware/README.pt-BR.md) | Firmware da placa Waveshare ESP32-S3-ETH, em C com ESP-IDF |
| [`test/`](firmware/README.pt-BR.md#testes-no-pc) | Testes do firmware que rodam no PC |
| [`windows/`](windows/README.pt-BR.md) | App do Windows, em Go |
| `site/` | O que está no ar em projetolumen.org. Toda mudança nela publica o site de novo |

Os arquivos prontos (firmware, app do Windows e arquivos 3D do case) estão na [última versão](https://github.com/cassiodeveloper/lumen/releases/latest). Licença: [GPL-3.0](LICENSE).
