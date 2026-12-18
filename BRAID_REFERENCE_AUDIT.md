# QORVEX — Auditoria de referência ML-KEM Braid / SPQR

**Fase:** 1.0 — comparação com a implementação de referência  
**Data da auditoria:** 2026-12-17  
**Escopo:** comparação arquitetural e de protocolo. Não é auditoria criptográfica nem declaração de interoperabilidade.

## Decisão executiva

A implementação atual `QORVEX-MLKEM-BRAID-1` deve permanecer identificada como um perfil experimental próprio. Não substituir silenciosamente o motor existente, não renomeá-lo para Signal Braid e não declarar compatibilidade com Signal.

A implementação de referência consultada é o repositório `signalapp/SparsePostQuantumRatchet`. O `Cargo.toml` da branch `main` consultada declara o pacote `spqr 1.7.0`, Rust mínimo 1.88.0 e licença `AGPL-3.0-only`. A versão da branch deve ser fixada por commit imutável antes de qualquer integração reprodutível.

**Conclusão técnica:** a integração de referência deve ser tratada como um segundo backend, de nível SPQR completo. O código oficial mantém o Braid dentro de módulos privados e oferece na API pública operações SPQR `initial_state`, `send` e `recv`, com estado e mensagens serializados e chaves de mensagem. Portanto, não é um substituto plug-and-play do contrato SCKA atual da QORVEX.

## Comparação

| Área | Referência Signal | Perfil atual QORVEX | Resultado |
|---|---|---|---|
| Unidade do protocolo | ML-KEM Braid como SCKA integrado ao SPQR | Provedor Braid próprio usado pelo ratchet QORVEX | Arquiteturas diferentes |
| KEM | ML-KEM-768 incremental | ML-KEM-768 incremental | Mesmo algoritmo-base não prova compatibilidade de bytes/estado |
| Partes ML-KEM-768 | header 64 B; EK 1152 B; CT1 960 B; CT2 128 B | Formato gerado pelo sidecar QORVEX | Exige vetores cruzados |
| Chunking | Codewords de 32 B, índice de chunk; implementação oficial usa codificação polinomial sistemática em GF(2^16) | Enquadramento e fragmentação próprios, com chunks de 64 B | Incompatível no fio |
| Mensagens | epoch uint64, tipo de payload e chunk index; tipos Hdr, Ek, EkCt1Ack, Ct1Ack, Ct1, Ct2 e None | Envelope/serialização próprios | Incompatível no fio |
| Máquina de estados | Estados explícitos para envio/recebimento intercalados, ACKs e troca de direção por época | Máquina/fluxo próprios | Não equivalência demonstrada |
| Autenticação interna | MAC de 32 B; no código consultado HMAC-SHA256, domínio por protocolo/tipo/época e atualização ratcheted via HKDF-SHA256 | HMAC-SHA256/HKDF-SHA256 com framing e domínios QORVEX | Mesmo nome de primitivas não equivale à mesma construção |
| Chaves de época | KDF de saída e regras de sending_epoch/receiving_epoch definidas pela especificação | Contrato e gestão de épocas próprios | Requer teste de consistência por época |
| API | SPQR completo: estado serializado, send/recv e chave opcional de mensagem | `SckaProvider` integrado ao ratchet local | Não é substituição direta |
| Bootstrap | Secret compartilhado prévio proveniente de handshake apropriado, por exemplo PQXDH | `QORVEX-AUTH-1`, handshake proprietário de quatro mensagens | Não interoperável com PQXDH |

## Detalhes normativos relevantes

### 1. ML-KEM incremental

Para ML-KEM-768, a especificação de referência define:

- `HEADER_SIZE = 64`
- `EK_SIZE = 1152`
- `CT1_SIZE = 960`
- `CT2_SIZE = 128`

O header transporta a seed e o hash SHA3-256 da chave de encapsulamento completa. O receptor pode produzir CT1 após receber o header; EK e CT1 seguem em paralelo; CT2 é finalizado após a recepção de EK e do reconhecimento de CT1.

### 2. Codificação e transporte

A referência recomenda codificação de apagamento Reed–Solomon sobre GF(2^16), com codewords de tamanho configurável; a implementação de referência consultada usa blocos de dados de 32 bytes e índices de chunk. A máquina de estados diferencia chunks de header, EK, CT1 e CT2, além de acknowledgements.

O perfil QORVEX atual possui serialização, framing e granularidade de chunk próprios. Mesmo que ambos tolerem perda e reordenação de fragmentos, isso não basta para decodificação cruzada.

### 3. Autenticação e derivação

O código de referência consultado usa MAC de 32 bytes, HMAC-SHA256 e KDFs HKDF-SHA256 com separação de domínio para atualização do autenticador e derivação da chave SCKA de cada época. O autenticador ratcheted deriva novas chaves a partir da chave raiz anterior e da nova entropia.

A QORVEX também utiliza HMAC-SHA256/HKDF-SHA256, mas sua construção, serialização e domínios de autenticação são próprios. Não se deve inferir equivalência criptográfica apenas porque os algoritmos subjacentes têm os mesmos nomes.

### 4. API e arquitetura

Na API pública da crate oficial, o estado é serializado e as operações são `initial_state`, `send` e `recv`. O envio pode retornar uma chave de mensagem, e a recepção pode devolver outra. A implementação do Braid em si permanece encapsulada em módulos internos.

Consequência: a integração oficial deve encapsular o SPQR completo, em vez de fingir que a crate fornece diretamente o trait SCKA usado pelo motor atual. Um adapter poderia chamar `send/recv`, mas não deve misturar as chaves de mensagem emitidas pelo SPQR oficial com o ratchet local sem uma especificação explícita.

### 5. Bootstrap

A especificação ML-KEM Braid inicializa os dois lados com um segredo compartilhado prévio; a Alice começa enviando o header e Bob começa aguardando esse header. O documento cita um handshake como PQXDH como origem possível desse segredo.

`QORVEX-AUTH-1` continua sendo um handshake experimental proprietário. Ele pode inicializar o backend QORVEX, mas não é PQXDH e não torna a QORVEX interoperável com clientes Signal.

## Verificação formal — o que a evidência permite afirmar

A especificação ML-KEM Braid afirma que modelos ProVerif demonstram, no modelo Dolev–Yao, correção, Forward Secrecy, Post-Compromise Security e autenticação mútua do protocolo. O repositório também descreve verificação com Hax/F* para ausência de panics e correção da aritmética do campo finito, além dos modelos ProVerif.

Isso não significa que:
- qualquer implementação independente do protocolo herde automaticamente essas provas;
- a aplicação QORVEX, seu bootstrap, persistência, transporte ou integração estejam formalmente verificados;
- os testes do projeto provem PCS contra todos os atacantes;
- o modelo TLA+ abstrato da QORVEX 0.8.0 cubra o Braid real ou o handshake QORVEX-AUTH-1.

## Licença e dependências

- A especificação do Braid declara domínio público.
- O código da crate oficial declara `AGPL-3.0-only`.
- O `Cargo.toml` de `signalapp/SparsePostQuantumRatchet` na branch consultada declara `spqr 1.7.0`, Rust 1.88.0 e `libcrux-ml-kem 0.0.10` com suporte incremental para ML-KEM-768.
- O sidecar atual da QORVEX utiliza sua própria combinação de dependências, incluindo uma versão diferente de libcrux. A compatibilidade de estado incremental não deve ser presumida entre versões.

Antes de distribuir um backend que dependa diretamente da crate oficial, revisar o impacto da licença AGPL no modelo de distribuição da QORVEX. Esta nota é uma sinalização técnica, não um parecer jurídico.

## Arquitetura aprovada para a próxima implementação

Manter os dois perfis isolados e explicitamente nomeados:

1. **`QORVEX-MLKEM-BRAID-1`** — perfil experimental atual; preservar compatibilidade com sessões e estados existentes.
2. **`SIGNAL-SPQR-REFERENCE-1`** — backend de referência separado, baseado na API pública SPQR e em uma revisão de licença; não reutilizar o nome do perfil atual.

O segundo backend deve ter armazenamento, versão de estado, mensagens e negociação próprios. Uma sessão nunca deve alternar de perfil implicitamente.

### Critérios de aceitação antes de chamar algo de interoperável

- Fixar a revisão upstream por commit, não por branch móvel.
- Definir o formato binário e os campos de mensagem exatamente, incluindo versão, época, índice e tipo.
- Reproduzir os tamanhos e as transformações incrementais ML-KEM-768 da referência.
- Testar dois endpoints independentes, com vetores e fixtures reproduzíveis.
- Testar perda, duplicação, reordenação, replay, corrupção, reinício e concorrência.
- Comparar estados serializados e chaves produzidas por época.
- Validar a integração do bootstrap separadamente.
- Só usar a expressão “compatível com Signal SPQR” após testes cruzados contra a implementação de referência; isso ainda não implicaria compatibilidade com o aplicativo Signal ou com PQXDH/Triple Ratchet completo.

## Fontes consultadas

- Especificação oficial: https://signal.org/docs/specifications/mlkembraid/
- Repositório de referência: https://github.com/signalapp/SparsePostQuantumRatchet
- README da implementação: https://github.com/signalapp/SparsePostQuantumRatchet/blob/main/README.md
- Cargo.toml da implementação: https://github.com/signalapp/SparsePostQuantumRatchet/blob/main/Cargo.toml

**Status da Fase 1.0:** auditoria de referência concluída; substituição do motor adiada deliberadamente até a implementação isolada, revisão de licença e testes cruzados. Nenhuma compatibilidade externa é declarada nesta fase.

