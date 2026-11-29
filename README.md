Simulador de Sistema Operacional

Etapa 01: Simulador de Sistema de Arquivos (OS)
Simulador em Python focado na camada lógica e física de um disco, demonstrando a estratégia de Alocação Indexada (i-node), mapeamento de blocos e cálculo de fragmentação interna/externa.

Etapa 02: Gerenciamento de Entrada e Saída (E/S) e Escalonamento de Disco

Criação de solicitações de E/S traduzidas em operações de disco, demonstração de ordenação e o atendimento de requisições de E/S na fila do disco, calculando o deslocamento total do braço, e também a implementação de abstração do armazenamento em arranjos de discos rígidos, ex: RAID.

Etapa 03: Criação de login, permissionamento e privilégios de usuário, e também criptografia e varredura através de antivirus simulado.

O sistema agora consegue diferenciar a execução do simulador entre Modo Usuário e Modo Kernel (Superusuário/Root). Operações críticas do sistema devem exigir privilégios elevados.Cadastro de múltiplos usuários e grupos. Armazenamento seguro de senhas utilizando rotinas de hashing (ex.: SHA-256 ou simulação equivalente com salt). Matriz de Acesso ou Lista de Controle de Acesso (ACL) associada aos arquivos/diretórios (permissões de leitura, escrita e execução: rwx para Proprietário, Grupo e Outros). Suporte a criptografia de dados em repouso (conteúdo criptografado antes da gravação no bloco físico).
(Anti-Vírus Simulado): Rotina de auditoria e varredura do Sistema de Arquivos capaz de checar a integridade dos blocos e identificar alterações não autorizadas ou assinaturas maliciosas.

Etapa 04: Implentação de Gerencimento de memória, análise e ocupação de processos e paginação de memória (22/11)

As principais melhorias introduzem um gerenciamento de memória híbrida e uma interface interativa reformulada. O simulador agora divide a RAM entre uma área reservada fixa de 4 MB (com alocação contígua para processos críticos, diagnóstico de fragmentação externa e compactação) e uma memória virtual paginada de 4 KB para processos comuns, contemplando análise de fragmentação interna, tradução de endereços, page faults, swap e substituição de páginas (LRU, Segunda Chance e FIFO). Além do controle de processos e relatórios de ocupação. 
Já a interface foi reorganizada em menus numerados com navegação instantânea sem Enter onde o usuário navega digitando números, preenchimento guiado passo a passo e saída sob demanda, exibindo detalhes extras apenas quando solicitado ou por meio do comando status.

Etapa 05: Implementação de Gerenciamento de Processos e Concorrência (28/11)

Quinta e última Etapa do simulador, com todas as novas funcionalidades entregues. O sistema agora possui:

Módulo de Gerenciamento de Processos e Concorrência
1. Autenticação: Login e logout com senhas protegidas por salt aleatório, hash SHA-256 e comparação segura (hmac).
2. Gestão de usuários e grupos: Criação de contas (useradd) sem sobrescrita e cadastro oficial de grupos (groupadd), com listagem de membros e privilégios.
3. Modos de execução: Controle entre MODO_KERNEL (root e integrantes do grupo admin) e MODO_USUARIO.
4. Controle de acesso (ACL): Verificação de permissões POSIX (rwx) em arquivos/diretórios e alteração via chmod validado.
5. Varredura antivírus por hash SHA-256 para detectar alterações indevidas e simulação de ataque direto no disco (hack_disk)

Segurança, usuários e Criação de grupos oficiais

No arquivo simulador_so_etapa04_atualizada, foram corrigidas várias funcionalidades que estavam apresentando bugs, e novas foram implementadas.

1. Cadastro oficial de grupos: Só é possível cadastrar usuários em grupos previamente registrados. (ex: devs, admins);
2. Dentro da seção de Segurança e Usuários agora é possível riar novos grupos oficiais e também listar todos os usuários e grupos (inclui contagem de membros e nível de privilégio);
3. Privilégios do grupo admin: Qualquer usuário criado no grupo admin entra em MODO_KERNEL ao autenticar (via is_admin()), com os mesmos poderes administrativos do root.
4. Proteção contra sobrescrita e comparação segura: create_user() impede substituir contas já existentes (protegendo root e carlos).

Bugs e funcionalidades corrigidas (Disco, Arquivos e Gerenciamento de Memória)

1. Agora o sistema possui alocação real de blocos no disco (através do Disk.allocate_blocks()) marca os blocos reservados como [ALOCADO] e os inodes como [INODE], impedindo que novos arquivos sobrescrevam /sistema/config.sys e disparem falsos alertas no antivírus;
2. Suporte a arquivos multi-bloco: O conteúdo é fatiado em blocos de até 4096 bytes UTF-8 sem quebrar caracteres, mantendo o hash de integridade consistente na leitura, criptografia e varredura;
3. Validação estrita de chmod e ACL: chmod só aceita o formato POSIX válido (rwx/- em cada posição), e check_permission() valida o caractere exato da ação;
4. Controle de acesso unificado: Leitura, criptografia, chmod e operações de memória exigem login; processos critical, compactação da RAM, troca de política de paginação e gerenciamento de processos de terceiros ficam restritos ao root ou ao MODO_KERNEL.
