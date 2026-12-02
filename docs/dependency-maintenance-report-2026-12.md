# Relatório de manutenção de dependências — 2026-12

## Protocol Alignment (Normative)

SPEX means **Secure Permissioned Exchange**.
SPEX is a **protocol**, not just an application.
Security comes before convenience.
Core cryptographic invariants are non-negotiable.
All architecture and behavior described in this document must remain aligned with:
**Secure. Permissioned. Explicit.**

Data da revisão: 2026-12-02. Versão do repositório após a revisão: 1.0.33.

Este documento registra o que foi atualizado, o que ficou de fora e por quê,
os problemas estruturais encontrados e a ordem recomendada das próximas
demandas. É um relatório operacional para o mantenedor, por isso está em
português; os documentos normativos continuam em inglês.

## 1. Resumo

- `cargo audit` no lockfile raiz: de 42 ocorrências de advisory para 2
  vulnerabilidades e 4 avisos de crate sem manutenção. As 2 vulnerabilidades
  restantes chegam apenas por `mls-rs-crypto-rustcrypto` 0.22.1 (versão mais
  recente) e estão cobertas por exceção com validade até 2027-01-01.
- As três vulnerabilidades que estavam em caminho ativo foram eliminadas do
  código do próprio SPEX: `libp2p-gossipsub`, SQLite embutido no bridge e
  `curve25519-dalek` no caminho de assinatura.
- Dez dependências diretas subiram de versão maior. Nenhuma linha de código de
  produção foi alterada; um teste foi ajustado e cinco testes novos fixam os
  bytes de Ed25519, Argon2id e do arquivo de estado cifrado.
- `chacha20poly1305` 0.11 **não** foi aplicado: exige mudar seis pontos de
  código AEAD de produção, o que estava fora do escopo aprovado.
- As seis atualizações de GitHub Actions do PR 171 do Dependabot foram
  incorporadas.

## 2. O que foi atualizado

### 2.1 Dependências diretas

| Crate | Antes | Depois | Tipo | Observação |
| --- | --- | --- | --- | --- |
| `libp2p` | 0.56.0 | 0.57.1 | maior | Corrige `libp2p-gossipsub` (RUSTSEC-2026-0534, -0536); remove `yamux` 0.12 e `hickory-proto` 0.25. |
| `rusqlite` | 0.39.0 | 0.43.0 | maior | `libsqlite3-sys` 0.37.0 → 0.40.0; corrige RUSTSEC-2026-0459 no bridge. |
| `ed25519-dalek` | 2.2.0 | 3.0.0 | maior | Caminho de assinatura do SPEX passa a usar `curve25519-dalek` 5.1.0. |
| `mls-rs` | 0.55.2 | 0.56.0 | maior | Sem mudança de código. |
| `argon2` | 0.5.3 | 0.6.0 | maior | Feature `std` deixou de existir; parâmetros padrão idênticos (19 MiB, t=2, p=1). |
| `reqwest` | 0.12.28 | 0.13.5 | maior | Feature `rustls-tls` renomeada para `rustls`. |
| `base64` | 0.22.1 | 0.23.1 | maior | Sem mudança de código. |
| `parking_lot` | 0.12.5 | 0.13.0 | maior | Sem mudança de código; exige Rust 1.95. |
| `dirs` | 6.0.0 | 7.0.0 | maior | Sem mudança de código. |
| `tokio` | 1.52.4 | 1.54.1 | compatível | Corrige RUSTSEC-2026-0386. |
| `mls-rs-crypto-rustcrypto` | 0.22.0 | 0.22.1 | compatível | |
| `sha2` | 0.11.0 | 0.11.3 | compatível | |
| `blake3` | 1.8.5 | 1.8.9 | compatível | |
| `clap` | 4.6.2 | 4.6.10 | compatível | |
| `keyring` | 4.1.5 | 4.2.0 | compatível | |
| `rand` | 0.10.2 | 0.10.4 | compatível | |
| `serde` / `serde_json` | 1.0.228 / 1.0.150 | 1.0.229 / 1.0.154 | compatível | |
| `thiserror` | 2.0.18 | 2.0.21 | compatível | |
| `futures` | 0.3.32 | 0.3.34 | compatível | |
| `proptest` (dev) | 1.11.0 | 1.12.0 | compatível | |

A dependência de teste `rand_core` 0.6 (alias `rand_core_06`) foi removida de
`spex-core`: o teste que a usava agora gera a chave pela mesma função de seed
do código de produção.

### 2.2 Lockfiles

- `Cargo.lock`: 298 pacotes mudaram de versão, entraram ou saíram.
- `fuzz/Cargo.lock`: regenerado a partir dos manifestos atuais.
- Saíram dos dois lockfiles: `yamux` 0.12, `tls_codec`, `x509-cert`, `core2`.

### 2.3 GitHub Actions (PR 171 do Dependabot)

| Action | Antes | Depois |
| --- | --- | --- |
| `github/codeql-action` (init, analyze) | 4.37.3 | 4.37.9 |
| `Swatinem/rust-cache` | `e18b497` | `f0d9c38` |
| `taiki-e/install-action` | 2.85.2 | 2.87.5 |
| `actions/upload-artifact` | 4.6.2 | 7.0.1 |
| `softprops/action-gh-release` | 3.0.2 | 3.0.3 |

Todas continuam fixadas por SHA de 40 caracteres. Os SHAs são os propostos
pelo Dependabot e não foram conferidos contra os repositórios de origem nesta
revisão.

### 2.4 Política e gates

- `.cargo/audit.toml` passou a ser a única lista de exceções do `cargo audit`
  (lockfile raiz e de fuzz). O workflow não passa mais `--ignore` em linha.
- `deny.toml`: `yanked` voltou de `warn` para `deny`; a lista `ignore` espelha
  o `audit.toml`.
- `scripts/release_gate_docs.sh`: só comentários e mensagens foram ajustados
  para o Yamux atual. As verificações são as mesmas.
- `docs/security-advisory-exceptions.md`: tabela reescrita (ver seção 4).

## 3. O que não foi atualizado

| Item | Disponível | Motivo |
| --- | --- | --- |
| `chacha20poly1305` | 0.11.0 | `Key::from_slice` e `Nonce::from_slice` ficaram obsoletos; `clippy -D warnings` falha em `crates/spex-mls/src/lib.rs` (linhas 622 e 635) e `crates/spex-client/src/lib.rs` (linhas 1031, 1392, 1442 e 2300). Exige mudança em código AEAD de produção. Sem advisory associado à 0.10. |
| `crypto-bigint` 0.5.5, `curve25519-dalek` 4.1.3, `ed25519-dalek` 2.2.0, `x25519-dalek` 2.0.1 | versões corrigidas existem | Transitivas de `mls-rs-crypto-rustcrypto` 0.22.1, que ainda não as adotou. Não forçar. |
| `paste`, `zvariant`, `zbus_names`, `zvariant_derive` | sem correção | Sem manutenção; transitivas de `libp2p-tcp` (Linux) e `keyring` (Linux). |

## 4. Advisories e exceções

Antes: as cinco exceções registradas venceram em 2026-09-22 e não foram
renovadas. As quatro execuções agendadas de CI na `main` inspecionadas
(2026-11-09 a 2026-11-30) falharam.

Depois:

| Advisory | Crate | Caminho | Situação |
| --- | --- | --- | --- |
| RUSTSEC-2026-0387 | `crypto-bigint` 0.5.5 | `p256`/`p384` em `mls-rs-crypto-rustcrypto` | Exceção até 2027-01-01. O cliente cria threads na suíte MLS `0x0001` (Curve25519), que não executa P-256/P-384. |
| RUSTSEC-2026-0620 | `curve25519-dalek` 4.1.3 | `ed25519-dalek` 2.2.0 e `x25519-dalek` 2.0.1 em `mls-rs-crypto-rustcrypto` | Exceção até 2027-01-01. Na faixa 4.0.0–4.1.3 o backend afetado só é compilado com toolchain nightly; builds de release usam stable. |
| RUSTSEC-2024-0436 | `paste` | `libp2p-tcp` → `if-watch` | Aviso (sem manutenção), acompanhado até 2027-01-01. |
| RUSTSEC-2026-0370/-0371/-0372 | `zvariant`, `zbus_names`, `zvariant_derive` | `keyring` → `zbus` | Aviso (sem manutenção), acompanhado até 2027-01-01. |

Dois pontos de atenção sobre as exceções:

1. `spex-mls` aceita qualquer suíte que o provedor criptográfico suporte
   (`cipher_suite_from_proto_suite`). Uma thread configurada com suíte P-256
   ou P-384 executaria o código coberto por RUSTSEC-2026-0387. Restringir a
   uma lista explícita é a demanda 2 da seção 7.
2. O job de fuzz compila com nightly. Em runner com AVX-512 IFMA o backend
   afetado por RUSTSEC-2026-0620 pode ser selecionado nesses binários de
   teste. Eles não são distribuídos.

**As exceções foram registradas sob a aprovação geral da tarefa. A confirmação
do mantenedor é o merge do PR.** Se não concordar com alguma, remova a linha
correspondente de `.cargo/audit.toml`, `deny.toml` e da tabela; o gate de
supply chain voltará a falhar para aquele advisory.

## 5. Validação executada

Executado localmente em Linux x86_64 com Rust 1.97.0 (stable), sobre a árvore
final:

| Verificação | Resultado |
| --- | --- |
| `cargo test --workspace --locked` (inclui doctests) | 219 aprovados, 0 falhas (214 antes + 5 novos) |
| `cargo test --workspace --locked --all-features` | 220 aprovados, 0 falhas |
| `cargo fmt --all -- --check` | passou |
| `cargo clippy --workspace --locked --all-targets --all-features -- -D warnings` | passou |
| `cargo doc --workspace --no-deps --all-features` com `-D warnings` | passou |
| `cargo audit` (raiz e `fuzz/Cargo.lock`) | passou; só avisos de crate sem manutenção |
| `cargo deny check` | advisories, bans, licenses e sources ok |
| `scripts/release_gate_docs.sh` e `scripts/release_gate_negative_test.sh` | passaram |
| `cargo check --locked` no workspace de fuzz | passou |
| `libp2p-dns` / `libp2p-mdns` no grafo ativo | ausentes |

Testes novos:

- `spex-core/tests/dependency_upgrade_kat.rs` (4 testes): vetor RFC 8032
  TEST 1 para Ed25519; saída Argon2id do PoW com os parâmetros mínimos,
  gerada com `argon2` 0.5.3 antes da atualização; rejeição de mensagem,
  assinatura, chave, entrada e destinatário adulterados.
- `crates/spex-client/tests/state_encryption_kat.rs` (1 teste): carrega um
  arquivo de estado cifrado gravado antes da atualização (argon2 0.5.3,
  base64 0.22.1) e rejeita senha errada e ciphertext adulterado.

Teste ajustado: `spex-core/tests/crypto_edge_cases.rs`.

Não executado localmente: `cargo nextest` (a suíte rodou com o executor padrão
do Cargo), os alvos de fuzz (exigem nightly), builds em macOS e Windows.

## 6. Problemas estruturais

Nenhum destes foi alterado nesta revisão. Estão em ordem de impacto.

| # | Problema | Evidência | Consequência |
| --- | --- | --- | --- |
| 1 | PRs de Cargo do Dependabot nunca ficam verdes | `version-guard.yml` exige `VERSION.md` alterado sempre que um `Cargo.toml` muda; o Dependabot não altera `VERSION.md`. | Todo PR de dependência Rust fica bloqueado e depende de trabalho manual. Os PRs 152 e 160 foram fechados sem merge. |
| 2 | Grupo único `*` no Dependabot | `.github/dependabot.yml` | Um salto maior quebrado (ed25519-dalek 3) travou as outras 18 atualizações do PR 175 por mais de cinco semanas. |
| 3 | Exceções vencem sem aviso | Vencimento em 2026-09-22; nenhuma issue ou alerta gerado. | A `main` ficou vermelha por semanas. |
| 4 | Alertas do Dependabot desativados | A API responde "Dependabot alerts are disabled for this repository". | Vulnerabilidades novas só aparecem na execução semanal de CI. |
| 5 | Suíte MLS não restrita | `cipher_suite_from_proto_suite` em `crates/spex-mls/src/lib.rs` | Ver seção 4, ponto 1. |
| 6 | macOS, Windows e beta só executam `cargo build` | `rust.yml`, `run_tests: false` | Erros de compilação em testes não aparecem nessas linhas: no PR 175 elas ficaram verdes com a suíte quebrada. |
| 7 | Versões repetidas em seis manifestos | Não há `[workspace.dependencies]`; `ed25519-dalek` aparece em quatro. | Cada atualização mexe em vários arquivos e pode divergir. |
| 8 | MSRV não declarado | Nenhum `rust-version`; o grafo atual exige Rust 1.95 (`parking_lot` 0.13). | Quem compila com toolchain antigo recebe erro sem explicação. |
| 9 | `#![forbid(unsafe_code)]` em 2 de 6 crates | Presente em `spex-core` e `spex-transport`. | A garantia não é imposta em `spex-mls`, `spex-bridge`, `spex-client` e `spex-cli`. |
| 10 | Arquivos de saída versionados na raiz | `build_out.txt`, `build_stderr.txt`, `test_out.txt`, `test_out2.txt` | Ruído; `build_out.txt` está em UTF-16. |
| 11 | Documentos defasados | `TODO.md` diz v1.0.18; `docs/pending-findings-resolution-report.md` difere da cópia em `docs/archive/`. | Leitor não sabe qual é a versão válida. |
| 12 | Tags incompletas | No remoto: v1.0.2–v1.0.4, v1.0.23, v1.0.24. | `TODO.md` TASK 1 continua aberta. |
| 13 | `spex-client/src/lib.rs` com 2.697 linhas | | Revisão de segurança difícil; estado, cifra, transporte e fluxo no mesmo arquivo. |
| 14 | Issues 162, 163 e 164 obsoletas | Apontam para os PRs 152, 160 e 161, fechados sem merge. | |

## 7. Próximas demandas

A próxima feature não foi definida nesta tarefa. Assumi o primeiro item de
manutenção do `ROADMAP.md`: expandir a matriz de CI para execução completa de
testes em Windows e macOS. As demandas 1 a 3 devem vir antes dela, porque sem
elas a `main` volta a ficar vermelha ou a matriz nova nasce bloqueada.

| Ordem | Demanda | Por quê | Tamanho |
| --- | --- | --- | --- |
| 1 | Destravar o Dependabot: grupos separados (patch/minor; maiores; crates criptográficos isolados) e regra do Version Guard para PRs do Dependabot | Problemas 1 e 2. Decisão sua: o guard pode dispensar PRs que só mudam versões de dependência, ou um workflow pode subir `VERSION.md` neles. | pequeno |
| 2 | Lista explícita de suítes MLS aceitas em `spex-mls` | Problema 5. Mudança de validação (mais restritiva); precisa de teste negativo e atualização de `docs/wire-format.md`. | pequeno |
| 3 | Migrar `chacha20poly1305` para 0.11 | Seis pontos AEAD; exige teste de resposta conhecida para a cifra de mensagem MLS antes da troca. | pequeno |
| 4 | Ligar alertas do Dependabot e criar aviso de vencimento de exceção (issue automática sete dias antes) | Problemas 3 e 4. O primeiro é uma opção em Settings → Code security. | pequeno |
| 5 | **Feature: matriz de CI completa em Windows e macOS** | Item do roadmap; resolve o problema 6. Pré-requisito: confirmar que a suíte passa nesses sistemas (backends de `keyring` diferem). | médio |
| 6 | `[workspace.dependencies]` e `rust-version` | Problemas 7 e 8. Mecânico. | pequeno |
| 7 | `#![forbid(unsafe_code)]` nos quatro crates restantes | Problema 9. Falha de compilação indica onde há `unsafe`. | pequeno |
| 8 | Limpeza: arquivos `.txt` da raiz, `TODO.md`, relatório duplicado, issues 162–164, tags | Problemas 10, 11, 12 e 14. | pequeno |
| 9 | Dividir `spex-client/src/lib.rs` em módulos | Problema 13. Refatoração sem mudança de comportamento. | médio |
| 10 | Reavaliar exceções em 2027-01-01 | Verificar se `mls-rs-crypto-rustcrypto` publicou versão com `crypto-bigint` ≥ 0.7.6 e `curve25519-dalek` ≥ 5.1.0. | pequeno |

## 8. Ações que só o mantenedor pode fazer

- Revisar e fazer o merge do PR desta revisão (confirma as exceções).
- Conferir os PRs 171 e 175 do Dependabot após o merge. O 171 fica sem
  diferença; o 175 deve ser recriado pelo Dependabot com o que restar
  (`chacha20poly1305` 0.11), que depende da demanda 3.
- Fechar as issues 162, 163 e 164.
- Ativar os alertas do Dependabot nas configurações do repositório.
- Publicar as tags pendentes (`TODO.md` TASK 1).

Secure. Permissioned. Explicit.
