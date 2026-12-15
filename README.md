# RootL Ark

**RootL Ark** é um cofre digital e formato de contêiner criptográfico (`.rootl`) pensado para guardar documentos, imagens, áudios, vídeos e diretórios inteiros dentro de um único arquivo portátil, verificável e independente de plataforma.

A ideia central do projeto é simples: em vez de espalhar arquivos sensíveis ou depender de formatos que expõem nomes e metadados, tudo vai para dentro de um único contêiner binário especificado de forma aberta. A implementação de referência em **Java 25 LTS** implementa integralmente a especificação `.rootl` v1.0, desenhada para que qualquer linguagem consiga ler e validar o arquivo no futuro.

---

## Recursos Disponíveis (v1.0.0)

- **Núcleo e Build:** Estrutura modular em Gradle com compilação estrita para Java 25 LTS (`--release 25` e `-Xlint:all,-serial -Werror`).
- **Motor Criptográfico:** Derivação de chave com **Argon2id**, separação de subchaves com **HKDF-SHA-256**, cifragem autenticada **AES-256-GCM**, encapsulamento de DEK (`KeyEnvelope`) e geração segura com CSPRNG.
- **Formato Binário `.rootl` v1:** Codecs determinísticos em Big-Endian para cabeçalho (64 bytes), envelope de chave (64 bytes), manifesto criptografado, frames de blocos (`ChunkFrame`) e rodapé estrutural (40 bytes), com limites rígidos contra cabeçalhos malformados.
- **Armazenamento por Streaming:** Inclusão e extração com blocos configuráveis (padrão de 4 MiB), compressão **Zstandard** opcional por tipo de mídia (`AUTO`, `NONE`, `ZSTD`), proteção contra *path traversal* (`SafePathResolver`) e reescrita transacional atômica (`StagingArea` + `fsync`).
- **Integridade Verificável:** Árvore de Merkle SHA-256 com separação de domínio entre folhas e nós internos, provas de inclusão (`MerkleProof`), validação de layout da `OBJECT REGION` e diagnóstico granular por chunk.
- **CLI Funcional (`rootl`):** Todos os comandos implementados com Picocli, entrada de senha mascarada no console ou via `--password-file`, `--password-env` e `--password-stdin`, incluindo rotação de senha sem re-cifrar os objetos.
- **Validação e Benchmarks:** Suíte completa de testes unitários, integração, matriz de adulteração, fuzzing de parsers binários e benchmarks JMH (`100 KB`, `10 MB`, `100 MB` e `Argon2id`).

---

## Arquitetura do Projeto

O código é dividido em módulos Gradle inspirados em Arquitetura Hexagonal, mantendo o formato binário desacoplado das bibliotecas criptográficas e do sistema de arquivos:

- `rootl-core` — Modelos de domínio (`ContainerId`, `ObjectId`, `ObjectMetadata`), limites defensivos, exceções e portas. Não possui dependências externas em runtime.
- `rootl-crypto` — Implementação de Argon2id (via Bouncy Castle), HKDF-SHA-256, AES-256-GCM, `KeyContext` com limpeza de memória ao fechar e construção de nonces/AAD.
- `rootl-format` — Especificação executável do formato `.rootl` v1 (`ContainerHeader`, `KeyEnvelope`, `ContainerManifest`, `ManifestEnvelope`, `ChunkFrame`, `ContainerFooter` e `ContainerStreamCodec`). Depende apenas de `rootl-core`.
- `rootl-storage` — Camada de streaming, chunking, compressão Zstandard opcional (`zstd-jni`), validação segura de caminhos (`SafePathResolver`) e transações atômicas.
- `rootl-integrity` — Cálculo de hashes, árvore de Merkle SHA-256 (`Sha256MerkleTree`), provas de inclusão (`MerkleProof`) e verificação granular de objetos/layout.
- `rootl-application` — Orquestração dos casos de uso (`create`, `open`, `add`, `list`, `info`, `extract`, `extract-all`, `remove`, `verify`, `password change`).
- `rootl-ui` — Interface interativa guiada no terminal (TUI), acionada via `rootl ui`.
- `rootl-cli` — Interface de linha de comando construída com Picocli (`rootl`).
- `rootl-benchmarks` — Micro e macrobenchmarks com JMH.
- `rootl-tests` — Testes de integração ponta a ponta, rotação de senha, matriz de adulteração e fuzzing dos parsers.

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

## Build, Testes, Empacotamento e Execução

Pré-requisitos: **Java 25 LTS** (ou superior compilando com `--release 25`) e **Gradle 9.x**.

```bash
# Compilar todos os módulos e rodar a suíte completa de testes
gradle check

# Gerar distribuição standalone da CLI 'rootl'
gradle :rootl-cli:installDist :rootl-cli:distZip

# Executar a CLI empacotada
./rootl-cli/build/install/rootl/bin/rootl --help

# Executar benchmarks JMH
gradle :rootl-benchmarks:runJmh
```

---

## Comandos da CLI (`rootl`)

```text
rootl create <arquivo.rootl> [--memory-kib <kib>] [--iterations <n>] [--chunk-size <bytes>] [--force]
rootl open <arquivo.rootl>
rootl add <arquivo.rootl> <caminho...> [--compression AUTO|NONE|ZSTD] [--replace] [--base-dir <dir>]
rootl list <arquivo.rootl>
rootl info <arquivo.rootl> [--public-only]
rootl extract <arquivo.rootl> <objeto> [--out <destino>]
rootl extract-all <arquivo.rootl> <diretorio-saida>
rootl remove <arquivo.rootl> <objeto...>
rootl verify <arquivo.rootl> [--merkle-only]
rootl password change <arquivo.rootl>
rootl ui [<arquivo.rootl>]
```

Para automação sem console interativo, utilize `--password-file <arquivo>`, `--password-env <VAR>` ou `--password-stdin` (e `--new-password-file` / `--new-password-env` na troca de senha).
