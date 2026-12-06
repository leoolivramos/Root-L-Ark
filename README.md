# RootL Ark

**RootL Ark** é um cofre digital e formato de contêiner criptográfico (`.rootl`) pensado para guardar documentos, imagens, áudios, vídeos e diretórios inteiros dentro de um único arquivo portátil, verificável e independente de plataforma.

A ideia central do projeto é simples: em vez de espalhar arquivos sensíveis ou depender de formatos que expõem nomes e metadados, tudo vai para dentro de um único contêiner binário especificado de forma aberta. O executável em **Java 25 LTS** é a implementação de referência, mas o formato `.rootl` v1 foi desenhado para que qualquer linguagem consiga ler e validar o arquivo no futuro.

---

## O que já funciona hoje

O projeto está em desenvolvimento incremental por fases:

- **Núcleo e Build:** Estrutura modular em Gradle com compilação estrita para Java 25 LTS (`--release 25`).
- **Motor criptográfico:** Derivação de chave com **Argon2id**, separação de subchaves com **HKDF-SHA-256**, cifragem autenticada **AES-256-GCM**, encapsulamento de DEK (`KeyEnvelope`) e geração segura com CSPRNG.
- **Formato binário `.rootl` v1:** Codecs determinísticos em Big-Endian para cabeçalho (64 bytes), envelope de chave (64 bytes), manifesto criptografado, frames de blocos (`ChunkFrame`) e rodapé estrutural (40 bytes), com limites rígidos contra cabeçalhos malformados.
- **Base de integridade e segurança:** Árvore de Merkle SHA-256 com separação de domínio entre folhas e nós internos, proteção contra *path traversal* na extração e estrutura inicial da CLI com Picocli.
- **Próximos passos:** Leitura/escrita de objetos em streaming com blocos de 4 MiB e compressão Zstandard opcional, verificação completa de integridade, comandos finais da CLI e benchmarks JMH.

---

## Arquitetura do Projeto

O código é dividido em módulos Gradle inspirados em Arquitetura Hexagonal, mantendo o formato binário desacoplado das bibliotecas criptográficas e do sistema de arquivos:

- `rootl-core` — Modelos de domínio (`ContainerId`, `ObjectId`, `ObjectMetadata`), limites defensivos, exceções e portas. Não possui dependências externas em runtime.
- `rootl-crypto` — Implementação de Argon2id (via Bouncy Castle), HKDF-SHA-256, AES-256-GCM, `KeyContext` com limpeza de memória ao fechar e construção de nonces/AAD.
- `rootl-format` — Especificação executável do formato `.rootl` v1 (`ContainerHeader`, `KeyEnvelope`, `ContainerManifest`, `ManifestEnvelope`, `ChunkFrame`, `ContainerFooter` e `ContainerStreamCodec`). Depende apenas de `rootl-core`.
- `rootl-storage` — Camada de streaming, chunking, compressão Zstandard opcional (`zstd-jni`), validação segura de caminhos (`SafePathResolver`) e transações atômicas.
- `rootl-integrity` — Cálculo de hashes e árvore de Merkle SHA-256 (`Sha256MerkleTree`).
- `rootl-application` — Orquestração dos casos de uso (`create`, `open`, `add`, `extract`, `remove`, `verify`, `password`).
- `rootl-cli` — Interface de linha de comando construída com Picocli (`rootl`).
- `rootl-benchmarks` — Micro e macrobenchmarks com JMH.
- `rootl-tests` — Testes de integração ponta a ponta, rotação de senha, adulteração e fuzzing dos parsers.

---

## Como o Formato `.rootl` v1 Funciona

Todos os inteiros são gravados em **Big-Endian** e nenhuma estrutura usa serialização nativa Java. Um arquivo `.rootl` segue esta sequência contígua:

```text
[ HEADER (64B) ] -> [ KEY ENVELOPE (64B) ] -> [ MANIFEST (cifrado) ] -> [ OBJECT REGION (chunks) ] -> [ FOOTER (40B) ]
```

1. **Header (64 bytes):** Magic `ROOTL\0\u0001\n`, versão (`1.0`), flags, identificadores de KDF e cifra, parâmetros do Argon2id (padrão: 64 MiB, 3 iterações, paralelismo 1), tamanho máximo de chunk (4 MiB), `salt` de 16 bytes e `containerId` (UUID v4). O parser valida os limites antes de alocar memória ou rodar a KDF.
2. **Key Envelope (64 bytes):** Guarda a **DEK** (256 bits aleatória) cifrada pela **KEK** (derivada da senha-mestra via Argon2id). Os 64 bytes do cabeçalho entram como AAD, impedindo adulteração de parâmetros KDF ou downgrade. Trocar a senha-mestra exige apenas re-cifrar a DEK.
3. **Manifest (criptografado):** Lista de objetos (`objectId`, caminho relativo UTF-8 normalizado com `/`, MIME type, tamanhos, timestamps, compressão, contagem de chunks, offset e raiz de Merkle do objeto) mais a raiz global de Merkle. Tudo protegido com AES-256-GCM usando subchave derivada da DEK via HKDF-SHA-256.
4. **Object Region:** Cada arquivo é dividido em chunks independentes (padrão de 4 MiB), comprimidos opcionalmente com Zstandard antes da cifragem. Cada objeto recebe uma subchave própria via HKDF, e cada chunk usa nonce único (`4B prefixo aleatório || 8B índice`) e AAD ligando contêiner, objeto, índice e tamanho.
5. **Footer (40 bytes):** Marcador final `ENDROOTL`, versão, quantidade de objetos e comprimentos das regiões para detectar truncamentos rapidamente.

---

## Segurança e Limites de Escopo

**O que o RootL Ark protege:**
- Confidencialidade dos dados e dos metadados (nomes, diretórios e tamanhos não ficam expostos).
- Resistência offline a força bruta na senha via Argon2id.
- Detecção de alteração, remoção, truncamento ou reordenação de blocos via AES-256-GCM + AAD + Merkle Tree.
- Bloqueio de *path traversal* na extração e preservação do cofre original em falhas de escrita por meio de reescrita transacional.

**Fora de escopo:**
- Máquina já comprometida por malware, keylogger ou leitura direta de RAM enquanto o cofre estiver aberto.
- Exclusão maliciosa do arquivo no disco ou análise do tamanho total do contêiner.

---

## Build, Testes e Execução

Pré-requisitos: **Java 25 LTS** (ou superior compilando com `--release 25`) e **Gradle 9.x**.

```bash
# Compilar todos os módulos e rodar a suíte completa de testes
gradle check

# Rodar apenas os testes
gradle test

# Ver os comandos disponíveis na CLI
gradle :rootl-cli:run --args="--help"
```

---

## Comandos Previstos da CLI

```text
rootl create <arquivo.rootl>
rootl open <arquivo.rootl>
rootl add <arquivo.rootl> <caminho...>
rootl list <arquivo.rootl>
rootl info <arquivo.rootl>
rootl extract <arquivo.rootl> <objeto>
rootl extract-all <arquivo.rootl> <destino>
rootl remove <arquivo.rootl> <objeto>
rootl verify <arquivo.rootl>
rootl password change <arquivo.rootl>
```
