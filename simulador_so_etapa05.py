import math
import hashlib
import hmac
import os
import sys
import time
import re
import random
from collections import deque

# =====================================================================
# CAMADA DE SEGURANÇA: IDENTIDADE, ACL, CRIPTOGRAFIA E INTEGRIDADE
# =====================================================================
class SecurityManager:
    """Gerencia Usuários, Grupos Oficiais, Autenticação, Modos de Execução e Criptografia"""
    ADMIN_GROUP = "admin"

    def __init__(self):
        # Registro oficial de grupos e banco de dados de usuários (Senhas com Salt + SHA-256)
        self.groups = {}
        self.users = {}
        self.current_user = None
        self.current_group = None
        self.mode = "MODO_USUARIO"

        # Registra grupos oficiais padrão
        self._register_group(self.ADMIN_GROUP, "Administradores do sistema (Acesso MODO_KERNEL)")
        self._register_group("devs", "Desenvolvedores e usuários padrão (MODO_USUARIO)")

        # Registra usuários padrão (root e carlos)
        self._register_user("root", self.ADMIN_GROUP, "root123")
        self._register_user("carlos", "devs", "senha123")

    def is_admin(self):
        """Retorna True se a sessão atual possui privilégios administrativos (root ou grupo admin)"""
        return (
            self.current_user is not None
            and (
                self.mode == "MODO_KERNEL"
                or self.current_user == "root"
                or self.current_group == self.ADMIN_GROUP
            )
        )

    def _register_group(self, group_name, description=""):
        name = group_name.strip()
        if not name:
            print("Erro: Nome do grupo não pode ser vazio.")
            return False
        if name in self.groups:
            print(f"Erro: O grupo '{name}' já existe no cadastro oficial.")
            return False
        self.groups[name] = {"description": description.strip() or "Grupo de usuários"}
        return True

    def create_group(self, group_name, description=""):
        """Cria um novo grupo oficial (restrito a administradores/root)"""
        if not self.is_admin():
            print("[NEGADO]: Operação restrita. Apenas usuários do grupo 'admin' ou 'root' podem criar grupos.")
            return False

        if self._register_group(group_name, description):
            print(f"Grupo '{group_name.strip()}' registrado com sucesso no cadastro oficial.")
            return True
        return False

    def _register_user(self, username, group, password):
        uname = username.strip()
        gname = group.strip()

        if not uname or not gname or not password:
            print("Erro: Usuário, grupo e senha são obrigatórios.")
            return False
        if uname in self.users:
            print(f"Erro: O usuário '{uname}' já existe. Sobrescrita não permitida.")
            return False
        if gname not in self.groups:
            grupos_validos = ", ".join(sorted(self.groups.keys()))
            print(f"Erro: Grupo '{gname}' não cadastrado. Grupos oficiais disponíveis: {grupos_validos}.")
            return False

        salt = os.urandom(16).hex()
        pwd_hash = hashlib.sha256((salt + password).encode()).hexdigest()
        self.users[uname] = {"group": gname, "salt": salt, "hash": pwd_hash}
        return True

    def create_user(self, username, group, password):
        """Cria um novo usuário validando privilégios, duplicidade e existência do grupo"""
        if not self.is_admin():
            print("[NEGADO]: Operação restrita. Apenas usuários do grupo 'admin' ou 'root' podem criar usuários.")
            return False

        if self._register_user(username, group, password):
            uname = username.strip()
            gname = group.strip()
            nivel = "MODO_KERNEL (Admin)" if (uname == "root" or gname == self.ADMIN_GROUP) else "MODO_USUARIO"
            print(f"Usuário '{uname}' (Grupo: {gname} | Privilégio: {nivel}) criado com sucesso no banco de dados.")
            return True
        return False

    def list_groups(self):
        print("\n--- GRUPOS OFICIAIS CADASTRADOS ---")
        print(f"{'GRUPO':<16} {'PRIVILÉGIO':<22} {'MEMBROS':<9} {'DESCRIÇÃO'}")
        for gname, info in self.groups.items():
            members_count = sum(1 for u in self.users.values() if u["group"] == gname)
            priv = "MODO_KERNEL (Admin)" if gname == self.ADMIN_GROUP else "MODO_USUARIO"
            print(f"{gname:<16} {priv:<22} {members_count:<9} {info['description']}")

    def list_users(self):
        print("\n--- USUÁRIOS CADASTRADOS ---")
        print(f"{'USUÁRIO':<16} {'GRUPO':<16} {'MODO DE EXECUÇÃO'}")
        for uname, data in self.users.items():
            modo = "MODO_KERNEL" if (uname == "root" or data["group"] == self.ADMIN_GROUP) else "MODO_USUARIO"
            print(f"{uname:<16} {data['group']:<16} {modo}")

    def login(self, username, password):
        if username not in self.users:
            return False

        user_data = self.users[username]
        attempt_hash = hashlib.sha256((user_data["salt"] + password).encode()).hexdigest()

        if hmac.compare_digest(attempt_hash, user_data["hash"]):
            self.current_user = username
            self.current_group = user_data["group"]
            self.mode = (
                "MODO_KERNEL"
                if (username == "root" or user_data["group"] == self.ADMIN_GROUP)
                else "MODO_USUARIO"
            )
            return True
        return False

    def logout(self):
        self.current_user = None
        self.current_group = None
        self.mode = "MODO_USUARIO"

    def check_permission(self, node, action, action_type):
        """
        Valida matriz de acesso rwx. action: 0(r), 1(w), 2(x)
        action_type: "LEITURA", "ESCRITA", "EXECUCAO"
        """
        if self.is_admin():
            return True  # Root e grupo admin têm poder administrativo absoluto

        perms = node.permissions
        owner_perms = perms[0:3]
        group_perms = perms[3:6]
        other_perms = perms[6:9]
        expected_char = ("r", "w", "x")[action]

        if self.current_user == node.owner:
            allowed = owner_perms[action] == expected_char
        elif self.current_group == node.group:
            allowed = group_perms[action] == expected_char
        else:
            allowed = other_perms[action] == expected_char

        if not allowed:
            def rwx_to_octal(rwx):
                return str((4 if rwx[0] == 'r' else 0) + (2 if rwx[1] == 'w' else 0) + (1 if rwx[2] == 'x' else 0))
            octal_perms = rwx_to_octal(owner_perms) + rwx_to_octal(group_perms) + rwx_to_octal(other_perms)

            print(f"\n[SISTEMA DE SEGURANÇA - VERIFICAÇÃO DE ACL]")
            print(f"Objeto      : {node.full_path}")
            print(f"Proprietário: {node.owner} (Grupo: {node.group})")
            print(f"Permissões  : {node.permissions} ({octal_perms})")
            print(f"Ação Pedida : {action_type} por '{self.current_user}' (Grupo: {self.current_group})\n")
            print(f"[NEGADO]: O usuário '{self.current_user}' não possui permissão de {action_type.lower()} no objeto '{node.full_path}'.")
            print("Tentativa não autorizada registrada nos logs do sistema.\n")
            return False

        return True

    def encrypt_data(self, data, key):
        """Simula criptografia gerando um Ciphertext"""
        cipher = hashlib.md5((data + key).encode()).hexdigest()[:10].upper()
        return f"0x{cipher}... (Encrypted Ciphertext)"

    def generate_integrity_hash(self, data):
        return hashlib.sha256(data.encode()).hexdigest()


# =====================================================================
# CAMADA FÍSICA: DISCO LÓGICO, ESCALONAMENTO E RAID 5 (MANTIDOS)
# =====================================================================
class Disk:
    def __init__(self, total_blocks=32, block_size=4096):
        self.total_blocks = total_blocks
        self.block_size = block_size
        self.free_count = total_blocks
        self.blocks = [{"type": "LIVRE", "info": "", "data_raw": ""} for _ in range(total_blocks)]

    def allocate_blocks(self, count):
        if count <= 0:
            return []
        if count > self.free_count:
            return None
        allocated = []
        for i in range(self.total_blocks):
            if self.blocks[i]["type"] == "LIVRE":
                self.blocks[i] = {"type": "[ALOCADO]", "info": "Reservado", "data_raw": ""}
                allocated.append(i)
                if len(allocated) == count:
                    break
        self.free_count -= len(allocated)
        return allocated


class DiskScheduler:
    def __init__(self, current_head_position=15):
        self.head_position = current_head_position

    def schedule_sstf(self, requests_queue):
        if not requests_queue:
            return
        pending = list(requests_queue)
        current_pos = self.head_position
        while pending:
            closest_track = min(pending, key=lambda track: abs(track - current_pos))
            current_pos = closest_track
            pending.remove(closest_track)
        self.head_position = current_pos


class RAID5Controller:
    def __init__(self, num_disks=3):
        self.num_disks = num_disks
        self.physical_disks = {1: {}, 2: {}, 3: {}}

    def write_data(self, filename, data_blocks):
        for stripe_idx, i in enumerate(range(0, len(data_blocks), 2)):
            b1 = data_blocks[i]
            b2 = data_blocks[i + 1] if i + 1 < len(data_blocks) else "NULO"
            parity_disk = 3 - (stripe_idx % 3)
            data_disks = [d for d in [1, 2, 3] if d != parity_disk]
            self.physical_disks[data_disks[0]][b1] = f"Dado {filename}"
            self.physical_disks[data_disks[1]][b2] = f"Dado {filename}"
            self.physical_disks[parity_disk][f"P({b1},{b2})"] = f"XOR({b1},{b2})"


# =====================================================================
# CAMADA DE MEMÓRIA: ALOCAÇÃO HÍBRIDA, PAGINAÇÃO, SWAP E COMPACTAÇÃO
# =====================================================================
class Process:
    """Representa um processo (PCB) no SO: memória, ciclo de vida, I/O e escalonamento"""
    def __init__(self, pid, name, size_bytes, proc_type, owner="root",
                 burst_time=0, priority=2, syscall_config=None, is_background=False):
        self.pid = pid
        self.name = name
        self.size_bytes = size_bytes
        self.proc_type = proc_type  # "critical" ou "normal"
        self.owner = owner
        self.page_table = {}        # {page_num: {"present": bool, "frame": int|None, "in_swap": bool, "used_bytes": int}}
        self.internal_fragmentation_bytes = 0

        # Atributos de ciclo de vida, perfil de I/O e escalonamento de CPU
        self.state = "NOVO"         # NOVO -> PRONTO -> EXECUTANDO -> BLOQUEADO -> CONCLUÍDO
        self.burst_time = burst_time
        self.remaining_burst = burst_time
        self.executed_time = 0
        self.priority = priority    # 1 = Alta, 2 = Média/Baixa, 3 = Baixa (menor número = maior prioridade)
        self.arrival_time = 0
        self.syscall_config = syscall_config
        self.unblock_time = None
        self.is_background = is_background
        self.threads = []

        # Métricas coletadas pelo escalonador de CPU
        self.completion_time = None
        self.waiting_time = 0
        self.blocked_time = 0


class ReservedMemoryManager:
    """Gerencia a Área Estática/Fixa (Reservada) da RAM com Alocação Contígua (4 MB)"""
    def __init__(self, total_kb=4096):
        self.total_kb = total_kb
        self.segments = [
            {"start_kb": 0, "size_kb": 1024, "process": "Núcleo Base do SO", "protected": True},
            {"start_kb": 1024, "size_kb": total_kb - 1024, "process": None, "protected": False}
        ]

    @staticmethod
    def _fmt_mb(kb):
        mb = kb / 1024.0
        if round(mb * 10) == mb * 10:
            return f"{mb:.1f} MB"
        return f"{mb:.2f} MB"

    def _coalesce_free_segments(self):
        """Mescla blocos livres adjacentes para evitar falsos fragmentos"""
        merged = []
        for seg in self.segments:
            if merged and merged[-1]["process"] is None and seg["process"] is None:
                merged[-1]["size_kb"] += seg["size_kb"]
            else:
                merged.append(seg)
        self.segments = merged

    def allocate(self, process_name, size_kb):
        """Aloca espaço contíguo (First-Fit) na Área Reservada"""
        if size_kb <= 0:
            print("Erro: Tamanho do processo deve ser maior que zero.")
            return False

        for idx, seg in enumerate(self.segments):
            if seg["process"] is None and seg["size_kb"] >= size_kb:
                start_kb = seg["start_kb"]
                end_kb = start_kb + size_kb
                remaining = seg["size_kb"] - size_kb

                allocated_seg = {
                    "start_kb": start_kb,
                    "size_kb": size_kb,
                    "process": process_name,
                    "protected": False
                }

                if remaining > 0:
                    free_remainder = {
                        "start_kb": end_kb,
                        "size_kb": remaining,
                        "process": None,
                        "protected": False
                    }
                    self.segments[idx:idx + 1] = [allocated_seg, free_remainder]
                else:
                    self.segments[idx] = allocated_seg

                print(f"\n[ALOCAÇÃO CONCLUÍDA] Processo '{process_name}' devidamente alocado de forma contígua na Área Reservada: [{self._fmt_mb(start_kb)} até {self._fmt_mb(end_kb)}] ({size_kb} KB).")
                return True

        free_segs = [s for s in self.segments if s["process"] is None]
        total_free = sum(s["size_kb"] for s in free_segs)
        max_free = max((s["size_kb"] for s in free_segs), default=0)

        if total_free >= size_kb:
            print(f"[FALHA DE ALOCAÇÃO - FRAGMENTAÇÃO EXTERNA]: Não há bloco contíguo único de {size_kb} KB.")
            print(f"Memória livre total: {total_free} KB | Maior bloco contíguo: {max_free} KB.")
            print("Use a opção de compactação da Área Reservada e tente novamente.")
        else:
            print(f"[ERRO]: Memória insuficiente na Área Reservada. Livre: {total_free} KB | Requisitado: {size_kb} KB.")
        return False

    def deallocate(self, process_name):
        """Libera o bloco contíguo ocupado por um processo crítico"""
        for seg in self.segments:
            if seg["process"] == process_name:
                if seg["protected"]:
                    print(f"[NEGADO]: '{process_name}' é protegido e não pode ser encerrado.")
                    return False
                start_kb = seg["start_kb"]
                end_kb = start_kb + seg["size_kb"]
                freed_kb = seg["size_kb"]
                seg["process"] = None
                self._coalesce_free_segments()

                print(f"[ENCERRAMENTO DE PROCESSO CRÍTICO] Processo '{process_name}' finalizado.")
                print(f"Área de {freed_kb} KB no intervalo [{self._fmt_mb(start_kb)} a {self._fmt_mb(end_kb)}] liberada na Área Reservada da RAM.")
                return True
        return False

    def get_metrics(self):
        free_segs = [s for s in self.segments if s["process"] is None]
        used_kb = sum(s["size_kb"] for s in self.segments if s["process"] is not None)
        total_free = sum(s["size_kb"] for s in free_segs)
        max_free = max((s["size_kb"] for s in free_segs), default=0)
        has_ext_frag = len(free_segs) > 1
        return {
            "total_kb": self.total_kb,
            "used_kb": used_kb,
            "free_kb": total_free,
            "max_contiguous_kb": max_free,
            "free_fragments": len(free_segs),
            "has_external_fragmentation": has_ext_frag
        }

    def _print_map(self):
        free_segs_count = sum(1 for s in self.segments if s["process"] is None)
        frag_idx = 0
        for seg in self.segments:
            start_kb = seg["start_kb"]
            end_kb = start_kb + seg["size_kb"]
            interval = f"[{self._fmt_mb(start_kb)} - {self._fmt_mb(end_kb)}]"
            size_str = f"({seg['size_kb']} KB)"

            if seg["process"] is not None:
                label = seg["process"]
                tag = "[OCUPADO]"
            else:
                if free_segs_count > 1:
                    frag_idx += 1
                    label = f"FRAGMENTO LIVRE {frag_idx}"
                    tag = "[LIVRE - LACUNA]"
                else:
                    label = "Bloco Livre Contíguo"
                    tag = "[LIVRE]"

            print(f"{interval:<18}: {label:<21} {size_str:<10} {tag}")

    def print_status(self):
        total_mb_str = f"{int(self.total_kb / 1024)} MB" if self.total_kb % 1024 == 0 else self._fmt_mb(self.total_kb)
        print(f"--- MAPA DA ÁREA CRÍTICA/RESERVADA DA RAM (Total: {total_mb_str} - Alocação Fixa) ---")
        self._print_map()

        metrics = self.get_metrics()
        total_free = metrics["free_kb"]
        max_free = metrics["max_contiguous_kb"]
        frags = metrics["free_fragments"]

        print("\n--- DIAGNÓSTICO DE FRAGMENTAÇÃO EXTERNA ---")
        print(f"Total de Memória Livre na Área Reservada : {total_free} KB ({self._fmt_mb(total_free)})")
        print(f"Maior Bloco Contíguo Disponível          : {max_free} KB ({self._fmt_mb(max_free)})")

        if metrics["has_external_fragmentation"]:
            print(f"Fragmentação Externa Detectada           : SIM ({frags} fragmentos não contíguos)")
            sample_req = (max_free + total_free) // 2
            print(f"Status: Uma requisição contígua de {sample_req} KB falhará por ausência de bloco único.")
        else:
            print("Fragmentação Externa Detectada           : NÃO (Espaço livre contíguo)")
            print(f"Status: Área reservada otimizada. Requisições contíguas de até {max_free} KB são atendidas.")

    def compact(self):
        """Realoca todos os processos ocupados contiguamente eliminando lacunas"""
        metrics = self.get_metrics()
        occupied = [s for s in self.segments if s["process"] is not None]

        needs_compaction = metrics["has_external_fragmentation"] or (
            len(self.segments) > 1 and self.segments[-1]["process"] is not None and metrics["free_kb"] > 0
        )

        print("[EXECUTANDO COMPACTAÇÃO DA ÁREA RESERVADA DA RAM]")
        if not needs_compaction:
            print("A Área Reservada já está compactada. Nenhuma realocação necessária.")
            return

        print("Realocando blocos contíguos para eliminar a fragmentação externa...")
        new_segments = []
        cursor = 0

        for seg in occupied:
            old_start = seg["start_kb"]
            old_end = old_start + seg["size_kb"]
            new_start = cursor
            new_end = cursor + seg["size_kb"]

            if new_start != old_start:
                print(
                    f"- Mapeamento de '{seg['process']}': "
                    f"[{self._fmt_mb(old_start)} a {self._fmt_mb(old_end)}] -> "
                    f"Ajustado para: [{self._fmt_mb(new_start)} a {self._fmt_mb(new_end)}]"
                )

            new_segments.append({
                "start_kb": new_start,
                "size_kb": seg["size_kb"],
                "process": seg["process"],
                "protected": seg["protected"]
            })
            cursor = new_end

        free_kb = self.total_kb - cursor
        if free_kb > 0:
            new_segments.append({
                "start_kb": cursor,
                "size_kb": free_kb,
                "process": None,
                "protected": False
            })

        self.segments = new_segments

        print("\n--- MAPA APÓS COMPACTAÇÃO ---")
        self._print_map()
        print(f"Resultado: Fragmentação externa eliminada. Maior bloco contíguo: {free_kb} KB.")


class VirtualMemoryManager:
    """Gerencia a Área Dinâmica (Paginação), Tradução, Page Faults, Swap e Substituição"""
    def __init__(self, num_frames=4, page_size=4096, policy="LRU"):
        self.num_frames = num_frames
        self.page_size = page_size
        self.policy = policy.upper()  # "LRU", "SECOND_CHANCE", "FIFO"
        self.frames = [None for _ in range(num_frames)]
        self.swap_space = {}          # {(pid, page_num): {"process_name": str, "saved_at": float}}
        self.clock_hand = 0
        self.page_faults = 0
        self.page_hits = 0
        self.swap_outs = 0

    def set_policy(self, policy):
        valid = {"LRU", "SECOND_CHANCE", "FIFO"}
        p = policy.upper()
        if p not in valid:
            print(f"Erro: Política '{policy}' inválida. Use: LRU, SECOND_CHANCE ou FIFO.")
            return False
        self.policy = p
        print(f"Algoritmo de substituição de páginas alterado para: {self.policy}")
        return True

    def register_process(self, process):
        """Gera a Tabela de Páginas sob demanda e calcula a fragmentação interna (sem exibir detalhes)"""
        size_bytes = process.size_bytes
        num_pages = max(1, math.ceil(size_bytes / self.page_size))

        remaining = size_bytes
        total_waste = 0
        for p in range(num_pages):
            used = min(self.page_size, remaining)
            remaining -= used
            waste = self.page_size - used
            total_waste += waste
            process.page_table[p] = {
                "present": False,
                "frame": None,
                "in_swap": False,
                "used_bytes": used
            }

        process.internal_fragmentation_bytes = total_waste

    def print_page_calculation(self, process):
        """Exibe somente o cálculo de páginas do processo"""
        size_bytes = process.size_bytes
        size_kb = size_bytes / 1024.0
        size_kb_str = f"{int(size_kb)}" if size_kb.is_integer() else f"{size_kb:.2f}"
        page_kb = self.page_size // 1024

        num_pages = len(process.page_table)
        ratio = size_bytes / self.page_size
        ratio_str = f"{int(ratio)}" if ratio.is_integer() else f"{ratio:.2f}".rstrip('0').rstrip('.')

        if num_pages == 1:
            pages_desc = "Página 0"
        elif num_pages == 2:
            pages_desc = "Páginas 0 e 1"
        else:
            pages_desc = "Páginas " + ", ".join(str(i) for i in range(num_pages - 1)) + f" e {num_pages - 1}"

        print("\n--- CÁLCULO DE PÁGINAS (MEMÓRIA VIRTUAL) ---")
        print(f"Processo            : {process.name} (PID {process.pid})")
        print(f"Tamanho do Processo : {size_kb_str} KB ({size_bytes} Bytes)")
        print(f"Tamanho da Página   : {page_kb} KB ({self.page_size} Bytes)")
        print(f"Cálculo de Páginas  : {size_kb_str} KB / {page_kb} KB = {ratio_str} -> Requer {num_pages} Página(s) Lógica(s) ({pages_desc}).")
        print("Status: Tabela de Páginas gerada sem alocar molduras na RAM (Alocação por demanda).")

    def print_internal_fragmentation(self, process):
        """Exibe somente a análise de fragmentação interna do processo"""
        num_pages = len(process.page_table)
        total_waste = process.internal_fragmentation_bytes

        print("\n--- ANÁLISE DE FRAGMENTAÇÃO INTERNA ---")
        for p in range(num_pages):
            used = process.page_table[p]["used_bytes"]
            pct = (used / self.page_size) * 100
            pct_str = f"{int(pct)}%" if pct.is_integer() else f"{pct:.1f}%"
            if used == self.page_size:
                print(f"Página Lógica {p} : {used} Bytes ocupados ({pct_str})")
            else:
                print(f"Página Lógica {p} : {used} Bytes ocupados ({pct_str} de uso)")

        if total_waste > 0:
            print(f"Fragmentação Interna Total: {total_waste} Bytes de desperdício na Página Lógica {num_pages - 1}.")
        else:
            print("Fragmentação Interna Total: 0 Bytes de desperdício (alinhamento exato com o tamanho da página).")

    def preload_page(self, process, page_num, age_ms=0, ref_bit=1):
        """Usado no boot para simular processos em segundo plano ocupando molduras na RAM Dinâmica"""
        for f_idx in range(self.num_frames):
            if self.frames[f_idx] is None:
                now = time.perf_counter()
                ts = now - (age_ms / 1000.0)
                self.frames[f_idx] = {
                    "pid": process.pid,
                    "process": process,
                    "page_num": page_num,
                    "loaded_at": ts,
                    "last_access": ts,
                    "last_access_sim_ms": 0,
                    "last_status": "PRELOAD",
                    "ref_bit": ref_bit
                }
                process.page_table[page_num]["present"] = True
                process.page_table[page_num]["frame"] = f_idx
                return f_idx
        return None

    def release_process(self, process):
        """Libera molduras na RAM Dinâmica e entradas no Swap de um processo encerrado"""
        freed_frames = []
        for f_idx, frame in enumerate(self.frames):
            if frame and frame["pid"] == process.pid:
                self.frames[f_idx] = None
                freed_frames.append(f_idx)

        removed_swap = [key for key in self.swap_space if key[0] == process.pid]
        for key in removed_swap:
            del self.swap_space[key]

        print(f"[ENCERRAMENTO DE PROCESSO VIRTUAL] Processo '{process.name}' (PID {process.pid}) finalizado.")
        print(f"Molduras liberadas na RAM Dinâmica: {freed_frames if freed_frames else 'Nenhuma'} | Páginas removidas do Swap: {len(removed_swap)}.")

    def translate_address(self, process, page_num):
        """Converte Página Lógica -> Moldura Física consultando a Tabela de Páginas"""
        if page_num not in process.page_table:
            print(f"[SEGMENTATION FAULT]: Página Lógica {page_num} inválida para '{process.name}' (máx: {len(process.page_table) - 1}).")
            return None

        entry = process.page_table[page_num]
        print("[TRADUÇÃO DE ENDEREÇO: PÁGINA LÓGICA -> MOLDURA FÍSICA]")

        if entry["present"]:
            frame_id = entry["frame"]
            self.page_hits += 1
            self.frames[frame_id]["last_access"] = time.perf_counter()
            self.frames[frame_id]["last_status"] = "HIT"
            self.frames[frame_id]["ref_bit"] = 1
            print(f"Solicitação: Página Lógica {page_num} -> Mapeada na Moldura Física {frame_id} (RAM Dinâmica) [HIT]")
            return frame_id
        else:
            origin = "Swap (Disco)" if entry["in_swap"] else "Alocação por Demanda (não carregada)"
            print(f"Solicitação: Página Lógica {page_num} -> Ausente na RAM ({origin}) [MISS / PAGE FAULT]")
            print(f"Dica: Use a opção 6 (Executar passo da CPU) para carregar a Página {page_num} na RAM.")
            return None

    def _select_victim_frame(self):
        """Executa o algoritmo de substituição configurado (LRU, SECOND_CHANCE ou FIFO)"""
        if self.policy == "LRU":
            victim_idx = min(range(self.num_frames), key=lambda i: self.frames[i]["last_access"])
            victim = self.frames[victim_idx]
            elapsed_ms = max(1, int((time.perf_counter() - victim["last_access"]) * 1000))
            print("Memória RAM cheia. Executando Substituição de Página (Algoritmo LRU):")
            print(f"- Analisando histórico de acesso: Página Lógica {victim['page_num']} do PID {victim['pid']} não é usada há {elapsed_ms}ms (Mais antiga).")
            return victim_idx

        elif self.policy == "SECOND_CHANCE":
            print("Memória RAM cheia. Executando Substituição de Página (Algoritmo SEGUNDA CHANCE):")
            while True:
                candidate = self.frames[self.clock_hand]
                if candidate["ref_bit"] == 1:
                    print(
                        f"- [Segunda Chance] Moldura {self.clock_hand} "
                        f"(PID {candidate['pid']}, Página {candidate['page_num']}): "
                        f"Bit R=1 -> Segunda chance concedida (Bit R zerado para 0)."
                    )
                    candidate["ref_bit"] = 0
                    self.clock_hand = (self.clock_hand + 1) % self.num_frames
                else:
                    victim_idx = self.clock_hand
                    print(
                        f"- [Vítima Selecionada] Moldura {victim_idx} "
                        f"(PID {candidate['pid']}, Página {candidate['page_num']}): Bit R=0 -> Escolhida para remoção."
                    )
                    self.clock_hand = (self.clock_hand + 1) % self.num_frames
                    return victim_idx

        else:  # FIFO
            victim_idx = min(range(self.num_frames), key=lambda i: self.frames[i]["loaded_at"])
            victim = self.frames[victim_idx]
            print("Memória RAM cheia. Executando Substituição de Página (Algoritmo FIFO):")
            print(f"- Analisando fila de chegada: Página Lógica {victim['page_num']} do PID {victim['pid']} foi a primeira a entrar na RAM.")
            return victim_idx

    def _select_victim_frame_silent(self):
        """
        Seleciona a moldura vítima conforme a política ativa (LRU, SECOND_CHANCE ou FIFO)
        sem imprimir o bloco verboso, retornando (indice_vitima, detalhe_explicativo).
        """
        if self.policy == "LRU":
            # Escolhe a moldura cujo último acesso é o mais antigo
            victim_idx = min(range(self.num_frames), key=lambda i: self.frames[i]["last_access"])
            victim = self.frames[victim_idx]
            elapsed_ms = max(1, int((time.perf_counter() - victim["last_access"]) * 1000))
            return victim_idx, f"não usada há {elapsed_ms}ms"

        elif self.policy == "SECOND_CHANCE":
            # Percorre o ponteiro circular concedendo segunda chance para páginas com Bit R=1
            while True:
                candidate = self.frames[self.clock_hand]
                if candidate["ref_bit"] == 1:
                    candidate["ref_bit"] = 0
                    self.clock_hand = (self.clock_hand + 1) % self.num_frames
                else:
                    victim_idx = self.clock_hand
                    self.clock_hand = (self.clock_hand + 1) % self.num_frames
                    return victim_idx, "Bit R=0 no algoritmo Segunda Chance"

        else:  # FIFO
            # Escolhe a página que entrou há mais tempo na RAM física
            victim_idx = min(range(self.num_frames), key=lambda i: self.frames[i]["loaded_at"])
            return victim_idx, "primeira a entrar na fila FIFO"

    def access_page_step(self, process, page_num, sim_time_ms, verbose=True):
        """
        Executa uma referência de memória virtual durante um ciclo de instrução da CPU.
        Atualiza métricas de HIT/PAGE FAULT, histórico LRU/Bit R e envia vítimas ao Swap.
        """
        # Valida se a página solicitada pertence ao espaço de endereçamento lógico do processo
        if page_num not in process.page_table:
            if verbose:
                print(f"CPU acessa: Página Lógica {page_num:02d} -> [SEGMENTATION FAULT] (Fora dos limites)")
            return "SEGFAULT"

        entry = process.page_table[page_num]

        # Caso 1: Página já residente em uma moldura física da RAM (HIT)
        if entry["present"]:
            frame_id = entry["frame"]
            self.page_hits += 1
            self.frames[frame_id]["last_access"] = time.perf_counter()
            self.frames[frame_id]["last_access_sim_ms"] = sim_time_ms
            self.frames[frame_id]["last_status"] = "HIT"
            self.frames[frame_id]["ref_bit"] = 1
            if verbose:
                print(
                    f"CPU acessa: Página Lógica {page_num:02d} -> "
                    f"[RAM: Moldura {frame_id:02d} - HIT] | "
                    f"Histórico {self.policy}: Pág {page_num:02d} atualizada (t={sim_time_ms}ms)"
                )
            return "HIT"

        # Caso 2: Página ausente na RAM (PAGE FAULT)
        self.page_faults += 1
        if verbose:
            print(f"CPU acessa: Página Lógica {page_num:02d} -> [PAGE FAULT!]")

        # Procura uma moldura livre antes de acionar substituição
        free_frame = next((i for i, f in enumerate(self.frames) if f is None), None)
        from_swap = entry["in_swap"]

        if free_frame is not None:
            target_frame = free_frame
        else:
            # RAM cheia: seleciona vítima segundo a política ativa e move para o Swap
            target_frame, reason = self._select_victim_frame_silent()
            victim = self.frames[target_frame]
            victim_proc = victim["process"]
            victim_page = victim["page_num"]

            victim_proc.page_table[victim_page]["present"] = False
            victim_proc.page_table[victim_page]["frame"] = None
            victim_proc.page_table[victim_page]["in_swap"] = True
            self.swap_space[(victim_proc.pid, victim_page)] = {
                "process_name": victim_proc.name,
                "saved_at": time.perf_counter()
            }
            self.swap_outs += 1

            if verbose:
                print(
                    f"Substituição {self.policy}: Página Lógica {victim_page:02d} do PID {victim_proc.pid} "
                    f"({reason}) removida para o Swap."
                )

        # Remove registro do Swap se a página requisitada estava nele
        if from_swap and (process.pid, page_num) in self.swap_space:
            del self.swap_space[(process.pid, page_num)]

        # Carrega a nova página na moldura escolhida e atualiza a Tabela de Páginas
        now = time.perf_counter()
        status_tag = "PAGE FAULT (SWAP)" if from_swap else "PAGE FAULT (NEW)"
        self.frames[target_frame] = {
            "pid": process.pid,
            "process": process,
            "page_num": page_num,
            "loaded_at": now,
            "last_access": now,
            "last_access_sim_ms": sim_time_ms,
            "last_status": status_tag,
            "ref_bit": 1
        }
        entry["present"] = True
        entry["frame"] = target_frame
        entry["in_swap"] = False

        if verbose:
            print(f"Página Lógica {page_num:02d} alocada na Moldura {target_frame:02d}.")
        return status_tag

    def print_ram_summary_table(self):
        """
        Imprime a tabela resumida das molduras da RAM Dinâmica mostrando
        qual processo/página ocupa cada moldura, o estado do último acesso e o instante lógico.
        """
        print("\n[RESUMO DA GERÊNCIA DE MEMÓRIA (RAM DINÂMICA)]")
        col_policy = f"Último Acesso ({self.policy})"
        border = "+------------------+---------------+-------------------+-------------------------+"
        print(border)
        print(f"| {'Moldura RAM (F)':^16} | {'Processo/Pág':^13} | {'Estado de Acesso':^17} | {col_policy:^23} |")
        print(border)

        for f_idx, frame in enumerate(self.frames):
            moldura_str = f"Moldura {f_idx:02d}"
            if frame is None:
                print(f"| {moldura_str:^16} | {'[LIVRE]':^13} | {'---':^17} | {'---':^23} |")
            else:
                proc_pag = f"PID {frame['pid']} / P{frame['page_num']}"
                status = frame.get("last_status", "PRELOAD")
                sim_t = frame.get("last_access_sim_ms", 0)
                time_str = f"t = {sim_t} ms (R={frame['ref_bit']})"
                print(f"| {moldura_str:^16} | {proc_pag:^13} | {status:<17} | {time_str:<23} |")

        print(border)

    def access_page(self, process, page_num, instruction=""):
        """Simula execução de instrução na CPU que referencia uma Página Lógica"""
        if page_num not in process.page_table:
            print(f"[SEGMENTATION FAULT]: Instrução '{instruction}' tentou acessar Página Lógica {page_num} fora dos limites de '{process.name}'.")
            return

        print("[CPU - REFERÊNCIA DE MEMÓRIA EM EXECUÇÃO]")
        print(f"{process.name} requisita acesso à Página Lógica {page_num}...")

        entry = process.page_table[page_num]
        if entry["present"]:
            frame_id = entry["frame"]
            self.page_hits += 1
            self.frames[frame_id]["last_access"] = time.perf_counter()
            self.frames[frame_id]["last_status"] = "HIT"
            self.frames[frame_id]["ref_bit"] = 1
            print(f"- Consulta Tabela de Páginas -> Página Lógica {page_num} PRESENTE na Moldura Física {frame_id} (RAM Dinâmica) [HIT].")
            return

        # PAGE FAULT
        self.page_faults += 1
        print(f"- Consulta Tabela de Páginas -> Página Lógica {page_num} NÃO ESTÁ NA RAM!")
        print(f"\n[PAGE FAULT DETECTADO]: Página Lógica {page_num} ausente na RAM!")

        free_frame = next((i for i, f in enumerate(self.frames) if f is None), None)
        from_swap = entry["in_swap"]

        if free_frame is not None:
            target_frame = free_frame
            origem = "Swap (Disco)" if from_swap else "Memória Secundária (Demanda)"
            print(f"Moldura livre encontrada na RAM Dinâmica (Moldura Física {target_frame}).")
            print(f"- Carregando Página Lógica {page_num} do {process.name} da {origem} na Moldura Física {target_frame}.")
        else:
            target_frame = self._select_victim_frame()
            victim = self.frames[target_frame]
            victim_proc = victim["process"]
            victim_page = victim["page_num"]

            print(f"- Removendo Página Lógica {victim_page} do PID {victim_proc.pid} da RAM -> Salvando no Swap (Disco).")
            victim_proc.page_table[victim_page]["present"] = False
            victim_proc.page_table[victim_page]["frame"] = None
            victim_proc.page_table[victim_page]["in_swap"] = True
            self.swap_space[(victim_proc.pid, victim_page)] = {
                "process_name": victim_proc.name,
                "saved_at": time.perf_counter()
            }
            self.swap_outs += 1

            print(f"- Carregando Página Lógica {page_num} do {process.name} na Moldura Física {target_frame} (RAM Dinâmica).")

        if from_swap and (process.pid, page_num) in self.swap_space:
            del self.swap_space[(process.pid, page_num)]

        now = time.perf_counter()
        self.frames[target_frame] = {
            "pid": process.pid,
            "process": process,
            "page_num": page_num,
            "loaded_at": now,
            "last_access": now,
            "last_access_sim_ms": 0,
            "last_status": "PAGE FAULT (SWAP)" if from_swap else "PAGE FAULT (NEW)",
            "ref_bit": 1
        }
        entry["present"] = True
        entry["frame"] = target_frame
        entry["in_swap"] = False

        print(f"- Tabela de Páginas atualizada: Página Lógica {page_num} ---> Moldura Física {target_frame}.")

    def get_metrics(self, normal_processes):
        used_frames = sum(1 for f in self.frames if f is not None)
        total_kb = (self.num_frames * self.page_size) // 1024
        used_kb = (used_frames * self.page_size) // 1024
        total_internal_frag = sum(p.internal_fragmentation_bytes for p in normal_processes)
        return {
            "total_frames": self.num_frames,
            "used_frames": used_frames,
            "free_frames": self.num_frames - used_frames,
            "total_kb": total_kb,
            "used_kb": used_kb,
            "swap_pages": len(self.swap_space),
            "page_faults": self.page_faults,
            "page_hits": self.page_hits,
            "swap_outs": self.swap_outs,
            "internal_frag_bytes": total_internal_frag
        }

    def print_status(self, normal_processes):
        m = self.get_metrics(normal_processes)
        pct = (m["used_frames"] / m["total_frames"]) * 100 if m["total_frames"] else 0

        print(f"--- MAPA DA ÁREA DINÂMICA / MEMÓRIA VIRTUAL (Total: {m['total_frames']} Molduras x {self.page_size // 1024} KB = {m['total_kb']} KB) ---")
        print(f"Política de Substituição Ativa : {self.policy}")
        print(f"Ocupação da RAM Dinâmica       : {m['used_frames']}/{m['total_frames']} molduras ({m['used_kb']} KB / {m['total_kb']} KB - {pct:.1f}%)")
        print(f"Estatísticas de Acesso         : {m['page_hits']} HIT(s) | {m['page_faults']} PAGE FAULT(s) | {m['swap_outs']} SWAP-OUT(s)\n")

        print("Molduras Físicas (RAM Dinâmica):")
        now = time.perf_counter()
        for f_idx, frame in enumerate(self.frames):
            if frame is None:
                print(f"  [Moldura {f_idx:02d}] : [LIVRE]")
            else:
                age_ms = max(1, int((now - frame["last_access"]) * 1000))
                print(
                    f"  [Moldura {f_idx:02d}] : {frame['process'].name:<18} "
                    f"(PID {frame['pid']}) | Página Lógica {frame['page_num']} "
                    f"| Bit R={frame['ref_bit']} | Último uso: há {age_ms}ms"
                )

        print("\nÁrea de Swap (Memória Secundária):")
        if not self.swap_space:
            print("  (Vazia - nenhuma página enviada para Swap)")
        else:
            for (pid, p_num), info in self.swap_space.items():
                print(f"  - PID {pid} ({info['process_name']}): Página Lógica {p_num} [EM SWAP]")

        print("\n--- RELATÓRIO DE FRAGMENTAÇÃO INTERNA (PROCESSOS PAGINADOS) ---")
        if not normal_processes:
            print("  Nenhum processo paginado ativo.")
        else:
            for p in normal_processes:
                num_pages = len(p.page_table)
                in_ram = sum(1 for e in p.page_table.values() if e["present"])
                print(
                    f"  - {p.name:<18} (PID {p.pid}) | {num_pages} pág(s) "
                    f"({in_ram} na RAM) | Desperdício interno: {p.internal_fragmentation_bytes} Bytes"
                )
            print(f"Fragmentação Interna Total no Sistema: {m['internal_frag_bytes']} Bytes ({m['internal_frag_bytes'] / 1024:.2f} KB).")


class MemoryManager:
    """Controlador Híbrido de Memória (Área Reservada Contígua + Área Virtual Paginada)"""
    def __init__(self, reserved_kb=4096, dynamic_frames=4, page_size=4096, security=None):
        self.reserved = ReservedMemoryManager(total_kb=reserved_kb)
        self.virtual = VirtualMemoryManager(num_frames=dynamic_frames, page_size=page_size, policy="LRU")
        self.security = security
        self.processes = {}  # {name: Process}
        self.next_pid = 101

        self._bootstrap_background_processes()

    def _require_auth(self):
        if self.security and not self.security.current_user:
            print("Erro: Sessão não autenticada. Faça login primeiro (Menu 1: root/root123 ou carlos/senha123).")
            return False
        return True

    def _require_kernel(self, operation_desc):
        if not self._require_auth():
            return False
        if self.security and not self.security.is_admin():
            print(f"[NEGADO]: Apenas o MODO_KERNEL (root ou grupo admin) pode {operation_desc}.")
            return False
        return True

    def _can_manage_process(self, proc, operation_desc):
        if not self._require_auth():
            return False
        if self.security and not self.security.is_admin() and self.security.current_user != proc.owner:
            print(
                f"[NEGADO]: O usuário '{self.security.current_user}' não tem permissão para "
                f"{operation_desc} o processo '{proc.name}' (Proprietário: {proc.owner})."
            )
            return False
        return True

    def _bootstrap_background_processes(self):
        p1 = Process(self.next_pid, "Sys_Daemon", 4096, "normal", owner="root", is_background=True)
        p1.state = "PRONTO"
        self.next_pid += 1
        self.virtual.register_process(p1)
        self.virtual.preload_page(p1, 0, age_ms=15, ref_bit=1)
        self.processes[p1.name] = p1

        p2 = Process(self.next_pid, "Bg_Service", 8192, "normal", owner="root", is_background=True)
        p2.state = "PRONTO"
        self.next_pid += 1
        self.virtual.register_process(p2)
        self.virtual.preload_page(p2, 0, age_ms=45, ref_bit=0)
        self.virtual.preload_page(p2, 1, age_ms=25, ref_bit=1)
        self.processes[p2.name] = p2

    @staticmethod
    def parse_size_to_bytes(size_str):
        s = size_str.strip().upper()
        if s.endswith("MB"):
            return int(float(s[:-2]) * 1024 * 1024)
        elif s.endswith("KB"):
            return int(float(s[:-2]) * 1024)
        elif s.endswith("B"):
            return int(float(s[:-1]))
        else:
            return int(float(s) * 1024)

    def create_process(self, name, size_str, proc_type, owner=None, silent=False):
        """Aloca o processo e retorna a instância criada (sem exibir listas extras)"""
        if not self._require_auth():
            return None

        resolved_owner = self.security.current_user if self.security else (owner or "root")

        if name in self.processes or name == "Núcleo Base do SO":
            print(f"Erro: Já existe um processo ativo com o nome '{name}'.")
            return None

        try:
            size_bytes = self.parse_size_to_bytes(size_str)
        except ValueError:
            print(f"Erro: Tamanho '{size_str}' inválido. Exemplos: 512KB, 10KB, 1MB.")
            return None

        if size_bytes <= 0:
            print("Erro: O tamanho do processo deve ser maior que zero.")
            return None

        ptype = proc_type.strip().lower()
        if ptype == "critical":
            if not self._require_kernel("alocar processos críticos na Área Reservada"):
                return None
            size_kb = max(1, math.ceil(size_bytes / 1024))
            if self.reserved.allocate(name, size_kb):
                proc = Process(self.next_pid, name, size_bytes, "critical", owner=resolved_owner)
                proc.state = "PRONTO"
                self.next_pid += 1
                self.processes[name] = proc
                return proc
            return None
        elif ptype in ("normal", "medium"):
            proc = Process(self.next_pid, name, size_bytes, "normal", owner=resolved_owner)
            proc.state = "PRONTO"
            self.next_pid += 1
            self.virtual.register_process(proc)
            self.processes[name] = proc
            if not silent:
                print(f"\n[ALOCAÇÃO CONCLUÍDA] Processo '{proc.name}' (PID {proc.pid}) devidamente alocado na Memória Virtual.")
            return proc
        else:
            print("Erro: Tipo inválido. Use 'critical' ou 'normal' (ou 'medium').")
            return None

    def terminate_process(self, name):
        if not self._require_auth():
            return

        if name == "Núcleo Base do SO":
            print("[NEGADO]: O 'Núcleo Base do SO' não pode ser finalizado.")
            return

        if name not in self.processes:
            print(f"Erro: Processo '{name}' não encontrado.")
            return

        proc = self.processes[name]
        if not self._can_manage_process(proc, "encerrar"):
            return

        proc.state = "CONCLUÍDO"
        if proc.proc_type == "critical":
            if self.reserved.deallocate(name):
                del self.processes[name]
        else:
            self.virtual.release_process(proc)
            del self.processes[name]

    def set_policy(self, policy):
        if not self._require_kernel("alterar a política de substituição de páginas"):
            return False
        return self.virtual.set_policy(policy)

    def translate_address(self, process_name, page_num):
        if not self._require_auth():
            return
        if process_name not in self.processes:
            print(f"Erro: Processo '{process_name}' não encontrado.")
            return
        proc = self.processes[process_name]
        if not self._can_manage_process(proc, "traduzir endereços de"):
            return
        if proc.proc_type != "normal":
            print(f"Aviso: '{process_name}' é um processo crítico alocado de forma contígua na Área Reservada (sem paginação).")
            return
        self.virtual.translate_address(proc, page_num)

    def execute_step(self, process_name, instruction, explicit_page=None):
        if not self._require_auth():
            return
        if process_name not in self.processes:
            print(f"Erro: Processo '{process_name}' não encontrado.")
            return
        proc = self.processes[process_name]
        if not self._can_manage_process(proc, "executar instruções em"):
            return
        if proc.proc_type != "normal":
            print(f"[CPU]: Executando instrução '{instruction}' no processo crítico '{process_name}' (Acesso direto à Área Reservada).")
            return

        page_num = explicit_page
        if page_num is None:
            match = re.search(r'(?:p[áa]gina|page)\s*(\d+)', instruction, re.IGNORECASE)
            if not match:
                match = re.search(r'(\d+)', instruction)
            if not match:
                print(f"Erro: Não foi possível identificar o número da página na instrução '{instruction}'.")
                return
            page_num = int(match.group(1))

        self.virtual.access_page(proc, page_num, instruction)

    def memory_status(self, scope="all"):
        normal_procs = [p for p in self.processes.values() if p.proc_type == "normal"]

        if scope == "reserved":
            self.reserved.print_status()
        elif scope == "virtual":
            self.virtual.print_status(normal_procs)
        else:
            r = self.reserved.get_metrics()
            v = self.virtual.get_metrics(normal_procs)
            r_pct = (r["used_kb"] / r["total_kb"]) * 100
            v_pct = (v["used_frames"] / v["total_frames"]) * 100

            print("===================================================================")
            print("  ANÁLISE CONSOLIDADA DE OCUPAÇÃO DA MEMÓRIA (MODELO HÍBRIDO)")
            print("===================================================================")
            print(f"[1] RAM Crítica/Reservada (Contígua) : {r['used_kb']} KB / {r['total_kb']} KB ({r_pct:.1f}%) | Livre: {r['free_kb']} KB")
            print(f"    Fragmentação Externa             : {'SIM (' + str(r['free_fragments']) + ' lacunas)' if r['has_external_fragmentation'] else 'NÃO'}")
            print(f"[2] RAM Dinâmica/Virtual (Paginada)  : {v['used_kb']} KB / {v['total_kb']} KB ({v_pct:.1f}%) | Molduras: {v['used_frames']}/{v['total_frames']}")
            print(f"    Swap (Memória Secundária)        : {v['swap_pages']} página(s) | Política: {self.virtual.policy}")
            print(f"    Fragmentação Interna Total       : {v['internal_frag_bytes']} Bytes")
            print("===================================================================\n")
            self.reserved.print_status()
            print("")
            self.virtual.print_status(normal_procs)
            print("")
            self.list_processes()

    def memory_compact(self):
        if not self._require_kernel("compactar a Área Reservada da RAM"):
            return
        self.reserved.compact()

    def list_processes(self):
        print("--- TABELA DE PROCESSOS ATIVOS ---")
        print(f"{'PID':<6} {'NOME':<22} {'TIPO':<12} {'TAMANHO':<12} {'ESTADO':<12} {'DONO'}")
        print(f"{'0':<6} {'Núcleo Base do SO':<22} {'critical':<12} {'1024 KB':<12} {'EXECUTANDO':<12} root")
        for p in self.processes.values():
            kb = p.size_bytes / 1024
            kb_str = f"{int(kb)} KB" if kb.is_integer() else f"{kb:.1f} KB"
            print(f"{p.pid:<6} {p.name:<22} {p.proc_type:<12} {kb_str:<12} {p.state:<12} {p.owner}")


# =====================================================================
# CAMADA DE PROCESSOS, CONCORRÊNCIA E ESCALONAMENTO DE CPU
# =====================================================================
class SimThread:
    """Representa uma Thread de execução pertencente a um Processo no simulador."""
    def __init__(self, tid, process, name):
        self.tid = tid
        self.process = process
        self.name = name
        # Ciclo de vida da thread: PRONTO -> EXECUTANDO -> BLOQUEADO -> CONCLUÍDO
        self.state = "PRONTO"


class Mutex:
    """
    Implementa um bloqueio de exclusão mútua (Mutex) para sincronização de Threads
    que disputam acesso à mesma Região Crítica.
    """
    def __init__(self, resource_name):
        self.resource_name = resource_name
        self.locked = False
        self.owner = None
        self.wait_queue = deque()  # Fila FIFO de threads bloqueadas aguardando o Mutex

    def acquire(self, thread, current_time_ms):
        """
        Tenta adquirir o Mutex para a thread solicitante.
        Se estiver livre, concede o bloqueio; se ocupado, transita a thread para BLOQUEADO.
        """
        print(f"[t={current_time_ms}ms] Thread {thread.name} (PID {thread.process.pid}) tenta acessar Região Crítica ('{self.resource_name}').")
        if not self.locked:
            # Recurso livre: a thread assume a posse do Mutex e entra na região crítica
            self.locked = True
            self.owner = thread
            thread.state = "EXECUTANDO"
            print(f"        Mutex [LIVRE] -> {thread.name} adquire o Mutex [BLOQUEADO].")
            return True

        # Recurso ocupado por outra thread: aplica bloqueio automático por exclusão mútua
        print(f"        Mutex [BLOQUEADO por {self.owner.name}]!")
        old_state = thread.state
        thread.state = "BLOQUEADO"
        self.wait_queue.append(thread)
        print(f"- Mudança de Estado de {thread.name}: {old_state} -> BLOQUEADO (Aguardando Mutex).")
        return False

    def release(self, thread, current_time_ms):
        """
        Libera o Mutex detido pela thread proprietária e acorda a próxima thread
        na fila de espera (se houver), devolvendo-a ao estado PRONTO.
        """
        if not self.locked or self.owner != thread:
            print(f"[t={current_time_ms}ms] Aviso: {thread.name} não detém o Mutex de '{self.resource_name}'.")
            return None

        print(f"[t={current_time_ms}ms] Thread {thread.name} (PID {thread.process.pid}) conclui Região Crítica ('{self.resource_name}') e libera o Mutex.")
        self.locked = False
        self.owner = None
        thread.state = "CONCLUÍDO"

        # Verifica se há threads aguardando o recurso para reativá-las automaticamente
        if self.wait_queue:
            next_thread = self.wait_queue.popleft()
            next_thread.state = "PRONTO"
            print(f"- Desbloqueio de Mutex: {next_thread.name} transita BLOQUEADO -> PRONTO e pode adquirir '{self.resource_name}'.")
            return next_thread
        return None


class ProcessConcurrencyManager:
    """
    Gerencia o ciclo de vida explícito de processos, perfil de I/O (Syscalls),
    referências dinâmicas de memória na CPU, concorrência de Threads/Mutex e
    o escalonador combinado de Prioridades + Round-Robin.
    """
    def __init__(self, memory_manager, security_manager, disk_scheduler):
        self.memory = memory_manager
        self.security = security_manager
        self.disk_scheduler = disk_scheduler
        self.sim_clock_ms = 0   # Relógio lógico global de simulação (ms)
        self.mutexes = {}       # Registro de mutexes ativos por nome do recurso

    @staticmethod
    def format_priority_label(priority):
        """Converte o nível numérico de prioridade em rótulo descritivo (1=Alta, 2=Baixa/Média...)."""
        if priority == 1:
            return "Alta"
        elif priority == 2:
            return "Baixa"
        return f"Nível {priority}"

    @staticmethod
    def parse_syscall_spec(syscall_spec):
        """
        Interpreta uma especificação textual de Syscall (ex: 'read_disk at 3ms (duration: 4ms)'
        ou 'random') e devolve um dicionário estruturado para o PCB do processo.
        """
        if not syscall_spec:
            return None

        spec = syscall_spec.strip()
        if spec.lower() in ("none", "nenhuma", "nao", "não"):
            return None

        # Perfil de evento aleatório que dispara E/S dinamicamente durante a execução
        if spec.lower() == "random":
            return {
                "mode": "random",
                "name": "io_random",
                "prob": 0.40,
                "duration_ms": 3,
                "triggered": False
            }

        # Perfil agendado: '<nome> at <instante>ms (duration: <duracao>ms)'
        pattern = re.compile(
            r"^(?P<name>[A-Za-z0-9_]+)\s+at\s+(?P<at>\d+)\s*ms\s*\(\s*duration\s*:\s*(?P<dur>\d+)\s*ms\s*\)$",
            re.IGNORECASE
        )
        match = pattern.match(spec)
        if match:
            return {
                "mode": "scheduled",
                "name": match.group("name"),
                "at_ms": int(match.group("at")),
                "duration_ms": int(match.group("dur")),
                "triggered": False
            }

        return None

    def transition_state(self, process, new_state, reason="", verbose=False):
        """
        Centraliza a máquina de estados do processo:
        NOVO -> PRONTO -> EXECUTANDO -> BLOQUEADO -> CONCLUÍDO.
        """
        old_state = process.state
        process.state = new_state
        if verbose:
            suffix = f" ({reason})" if reason else ""
            print(f"- Mudança de Estado [PID {process.pid} - {process.name}]: {old_state} -> {new_state}{suffix}.")

    def get_schedulable_processes(self):
        """Retorna os processos criados pelo usuário (excluindo daemons de segundo plano do boot)."""
        return [p for p in self.memory.processes.values() if not p.is_background and p.burst_time > 0]

    def create_process_with_io(self, name, burst_ms, priority, proc_type="normal",
                               size_str="32KB", syscall_config=None, arrival_time=0):
        """
        Cria um processo integrado ao MemoryManager definindo burst time, prioridade,
        tipo de alocação (critical/normal) e perfil de I/O (Syscall agendada ou aleatória).
        Executa a transição explícita de ciclo de vida: NOVO -> PRONTO.
        """
        # Valida parâmetros básicos de escalonamento
        if burst_ms <= 0:
            print("Erro: O burst time deve ser maior que 0 ms.")
            return None
        if priority < 1:
            print("Erro: A prioridade deve ser um número inteiro maior ou igual a 1 (1 = Alta).")
            return None

        # Aloca o processo usando o controlador híbrido de memória (mantendo regras de segurança/ACL)
        proc = self.memory.create_process(name, size_str, proc_type, silent=True)
        if not proc:
            return None

        # Configura os metadados do PCB para o escalonador e perfil de I/O
        proc.state = "NOVO"
        proc.burst_time = burst_ms
        proc.remaining_burst = burst_ms
        proc.executed_time = 0
        proc.priority = priority
        proc.arrival_time = arrival_time
        proc.syscall_config = syscall_config
        proc.unblock_time = None
        proc.completion_time = None
        proc.waiting_time = 0
        proc.blocked_time = 0

        # Transição explícita do ciclo de vida: NOVO -> PRONTO (após alocação de memória)
        self.transition_state(proc, "PRONTO")

        # Exibe o resumo padronizado conforme Exemplo 1
        prio_label = self.format_priority_label(priority)
        aloc_desc = (
            "Área Reservada Contígua (RAM Crítica)"
            if proc.proc_type == "critical"
            else f"Memória Virtual Paginada (Tabela de Páginas criada: {len(proc.page_table)} página(s))"
        )

        if syscall_config is None:
            io_desc = "Nenhuma (Perfil CPU-Bound)"
        elif syscall_config["mode"] == "scheduled":
            io_desc = (
                f"Agendada ({syscall_config['name']}) para t={syscall_config['at_ms']}ms "
                f"(Duração do Bloqueio: {syscall_config['duration_ms']}ms)"
            )
        else:
            io_desc = (
                f"Evento Aleatório Habilitado "
                f"(Probabilidade: {int(syscall_config['prob'] * 100)}% | Duração: {syscall_config['duration_ms']}ms)"
            )

        print(f"\n[CRIAÇÃO DE PROCESSO] PID: {proc.pid} | Nome: {proc.name} | Prioridade: {proc.priority} ({prio_label})")
        print(f"Alocação      : {aloc_desc}")
        print(f"Burst Time    : {proc.burst_time}ms | Tipo: {proc.proc_type} | Dono: {proc.owner}")
        print(f"Syscall/I/O   : {io_desc}")
        print(f"Ciclo de Vida : NOVO -> {proc.state}")
        return proc

    def load_demo_scenario(self):
        """
        Carrega rapidamente três processos de exemplo (App_Web, App_Render e App_Calc)
        para testar imediatamente os Exemplos 1, 2, 3 e 4 sem digitação repetitiva.
        """
        if not self.memory._require_auth():
            return False

        criados = 0
        demo_specs = [
            ("App_Web", 8, 1, "normal", "32KB", self.parse_syscall_spec("read_disk at 3ms (duration: 4ms)")),
            ("App_Render", 5, 2, "normal", "24KB", self.parse_syscall_spec("random")),
            ("App_Calc", 4, 1, "normal", "16KB", None),
        ]

        for name, burst, prio, ptype, size_str, sc in demo_specs:
            if name not in self.memory.processes:
                proc = self.create_process_with_io(name, burst, prio, ptype, size_str, sc)
                if proc:
                    criados += 1

        if criados == 0:
            print("Aviso: Os processos de demonstração (App_Web, App_Render, App_Calc) já estão carregados.")
        else:
            print(f"\n> Cenário de teste pronto: {criados} processo(s) carregado(s) na Fila de Pronto.")
        return True

    def run_memory_simulation(self, process_name, steps=3, page_sequence=None):
        """
        Simula a execução passo a passo de um processo fazendo referências dinâmicas
        a páginas de memória virtual, atualizando as molduras da RAM e o histórico
        do algoritmo de substituição ativo (LRU/SECOND_CHANCE/FIFO), exibindo a tabela resumo.
        """
        if not self.memory._require_auth():
            return

        if process_name not in self.memory.processes:
            print(f"Erro: Processo '{process_name}' não encontrado.")
            return

        proc = self.memory.processes[process_name]
        if not self.memory._can_manage_process(proc, "simular execução de"):
            return

        if proc.proc_type != "normal":
            print(f"Aviso: '{proc.name}' está na Área Reservada Contígua (sem paginação virtual).")
            return

        if steps <= 0:
            print("Erro: A quantidade de passos deve ser maior que zero.")
            return

        num_pages = len(proc.page_table)
        # Se o usuário não informar sequência manual, gera referências dinâmicas válidas para o processo
        if not page_sequence:
            # Tenta produzir uma mistura realista de hits e page faults
            page_sequence = [random.randint(0, num_pages - 1) for _ in range(steps)]
        else:
            steps = len(page_sequence)

        # Coloca o processo em EXECUTANDO durante o ciclo de instruções
        prev_state = proc.state
        self.transition_state(proc, "EXECUTANDO")

        for step_idx in range(1, steps + 1):
            self.sim_clock_ms += 1
            target_page = page_sequence[step_idx - 1]
            print(f"\n--- STEP {step_idx} (t={self.sim_clock_ms}ms) | Executando PID {proc.pid} ({proc.name}) ---")
            # Executa a referência na RAM Dinâmica (atualiza molduras, Swap e LRU/Bit R)
            self.memory.virtual.access_page_step(proc, target_page, self.sim_clock_ms, verbose=True)

        # Devolve ao estado anterior (PRONTO) se ainda não foi concluído
        if prev_state != "CONCLUÍDO":
            self.transition_state(proc, "PRONTO")

        # Imprime o quadro resumo das molduras da RAM Dinâmica (conforme Exemplo 2)
        self.memory.virtual.print_ram_summary_table()

    def simulate_syscall_and_mutex(self, syscall_proc_name=None, mutex_proc_name=None, resource_name="Buffer_Video"):
        """
        Demonstra os dois mecanismos de bloqueio automático do SO (Exemplo 3):
        1) Transição EXECUTANDO -> BLOQUEADO ao atingir uma Syscall agendada de disco,
           liberando a CPU para o próximo processo da Fila de Pronto;
        2) Disputa concorrente de duas Threads (T1 e T2) por um Mutex sobre uma Região Crítica,
           bloqueando automaticamente T2 até a liberação do recurso por T1.
        """
        if not self.memory._require_auth():
            return

        schedulable = self.get_schedulable_processes()

        # Seleciona o processo que disparará a Syscall (priorizando um com syscall agendada)
        if syscall_proc_name and syscall_proc_name in self.memory.processes:
            p_io = self.memory.processes[syscall_proc_name]
        else:
            p_io = next(
                (p for p in schedulable if p.syscall_config and p.syscall_config["mode"] == "scheduled"),
                schedulable[0] if schedulable else None
            )

        if not p_io:
            print("Erro: Não há processos cadastrados para simular. Crie processos na opção 1 ou carregue o cenário na opção 6.")
            return

        if not self.memory._can_manage_process(p_io, "simular Syscall em"):
            return

        # Seleciona um segundo processo para assumir a CPU e executar concorrência de Threads/Mutex
        if mutex_proc_name and mutex_proc_name in self.memory.processes:
            p_mtx = self.memory.processes[mutex_proc_name]
        else:
            p_mtx = next((p for p in schedulable if p.pid != p_io.pid), p_io)

        # Determina instante e duração da Syscall para a simulação
        if p_io.syscall_config and p_io.syscall_config["mode"] == "scheduled":
            sc_name = p_io.syscall_config["name"]
            sc_at = p_io.syscall_config["at_ms"]
            sc_dur = p_io.syscall_config["duration_ms"]
        else:
            sc_name = "read_disk"
            sc_at = 3
            sc_dur = 4

        t_now = max(self.sim_clock_ms, sc_at)
        unblock_at = t_now + sc_dur

        # --- PARTE 1: BLOQUEIO AUTOMÁTICO POR SYSCALL EMBUTIDA ---
        print(f"\n--- CONTINUAÇÃO DA EXECUÇÃO (t={t_now}ms) ---")
        self.transition_state(p_io, "EXECUTANDO")
        print(f"[SYSCALL DETECTADA]: PID {p_io.pid} ({p_io.name}) atingiu a instrução '{sc_name}' agendada para t={sc_at}ms!")

        # Dispara requisição simulada no escalonador físico SSTF do disco
        self.disk_scheduler.schedule_sstf([random.randint(0, 31)])

        # Transição automática EXECUTANDO -> BLOQUEADO
        self.transition_state(p_io, "BLOQUEADO", reason="E/S de Disco", verbose=True)
        p_io.unblock_time = unblock_at
        print(f"- Tempo de Retorno Previsto do Bloqueio: {sc_dur}ms (Desbloqueio em t={unblock_at}ms).")
        print(f"- CPU liberada -> Escalonador seleciona próximo processo da Fila de Pronto: PID {p_mtx.pid} ({p_mtx.name}).")
        self.transition_state(p_mtx, "EXECUTANDO")

        # --- PARTE 2: CONCORRÊNCIA DE THREADS E EXCLUSÃO MÚTUA (MUTEX) ---
        print(f"\n[CONCORRÊNCIA DE THREADS EM PID {p_mtx.pid} ({p_mtx.name})]")
        mutex = Mutex(resource_name)
        self.mutexes[resource_name] = mutex

        # Cria duas threads dentro do processo selecionado para disputar a Região Crítica
        t1 = SimThread(1, p_mtx, "T1")
        t2 = SimThread(2, p_mtx, "T2")
        p_mtx.threads = [t1, t2]

        # Em t+1, T1 adquire o Mutex livre
        t_now += 1
        mutex.acquire(t1, t_now)

        # Em t+2, T2 tenta acessar a mesma Região Crítica e é bloqueada automaticamente
        t_now += 1
        t2.state = "EXECUTANDO"
        mutex.acquire(t2, t_now)

        # Em t+3, T1 conclui a Região Crítica, libera o Mutex e desbloqueia T2
        t_now += 1
        awakened = mutex.release(t1, t_now)
        if awakened:
            mutex.acquire(awakened, t_now)
            mutex.release(awakened, t_now + 1)
            t_now += 1

        # Retorno do processo bloqueado por E/S ao estado PRONTO ao atingir o tempo de desbloqueio
        t_final = max(t_now, unblock_at)
        self.sim_clock_ms = t_final
        print(f"\n[t={t_final}ms] Evento E/S: PID {p_io.pid} ({p_io.name}) conclui '{sc_name}'.")
        self.transition_state(p_io, "PRONTO", reason="Retorno de E/S", verbose=True)
        p_io.unblock_time = None
        self.transition_state(p_mtx, "PRONTO")

    def run_priority_rr_scheduler(self, quantum_ms=2):
        """
        Executa o escalonador combinado de Prioridades + Round-Robin (Exemplo 4).
        Processos são organizados em filas por nível de prioridade (menor número = maior prioridade)
        e compartilhados por Round-Robin dentro do mesmo nível com o Quantum informado.
        Calcula e exibe Linha do Tempo, WT, TAT, AWT, ATT, Trocas de Contexto e Utilização da CPU.
        """
        if not self.memory._require_auth():
            return

        if quantum_ms <= 0:
            print("Erro: O Quantum deve ser um inteiro maior que zero (em ms).")
            return

        procs = self.get_schedulable_processes()
        if not procs:
            print("Erro: Nenhum processo escalonável encontrado. Crie processos na opção 1 ou carregue o cenário na opção 6.")
            return

        # Prepara/reinicia os contadores de simulação dos processos para uma rodada limpa do escalonador
        for p in procs:
            p.state = "PRONTO"
            p.remaining_burst = p.burst_time
            p.executed_time = 0
            p.unblock_time = None
            p.completion_time = None
            p.waiting_time = 0
            p.blocked_time = 0
            if p.syscall_config:
                p.syscall_config["triggered"] = False

        # Monta as filas de pronto agrupadas por prioridade
        ready_queues = {}
        for p in sorted(procs, key=lambda x: (x.priority, x.arrival_time, x.pid)):
            ready_queues.setdefault(p.priority, deque()).append(p)

        print(f"\n> schedule --algorithm Priority_RR --quantum {quantum_ms}ms")
        print("Fila de Pronto Inicial:")
        for prio in sorted(ready_queues.keys()):
            label = self.format_priority_label(prio)
            desc_list = ", ".join(f"PID {p.pid} ({p.name}, Burst {p.burst_time}ms)" for p in ready_queues[prio])
            print(f"- Prioridade {prio} ({label:<5}): [{desc_list}]")

        print("\n--- LINHA DO TEMPO DA CPU ---")

        t = 0
        current_proc = None
        slice_start = 0
        quantum_used = 0
        last_pid = None
        context_switches = 0
        cpu_busy_time = 0
        idle_start = None
        blocked_list = []

        # Conta métricas de paginação antes da simulação para exibir o delta ao final
        hits_before = self.memory.virtual.page_hits
        faults_before = self.memory.virtual.page_faults
        swaps_before = self.memory.virtual.swap_outs

        def has_pending():
            """Verifica se ainda existem processos não concluídos no sistema."""
            return any(p.state != "CONCLUÍDO" for p in procs)

        def highest_ready_priority():
            """Retorna o nível de prioridade mais alto (menor inteiro) com fila não vazia."""
            non_empty = [pr for pr, q in ready_queues.items() if q]
            return min(non_empty) if non_empty else None

        def priority_level_empty(prio):
            """Verifica se todos os processos de um determinado nível de prioridade foram concluídos."""
            return all(p.state == "CONCLUÍDO" for p in procs if p.priority == prio)

        # Loop principal tick a tick (1ms por iteração)
        while has_pending():
            # 1) Verifica desbloqueios de E/S agendados para o instante t
            unblocked_now = [p for p in blocked_list if p.unblock_time == t]
            for p in unblocked_now:
                blocked_list.remove(p)
                p.unblock_time = None
                p.state = "PRONTO"
                ready_queues[p.priority].append(p)

                # Encerra registro de ociosidade caso a CPU estivesse parada
                if idle_start is not None:
                    print(f"[{idle_start}ms - {t}ms] CPU OCIOSA (Aguardando retorno de E/S)")
                    idle_start = None

                print(f"[{t}ms]       Evento E/S: PID {p.pid} ({p.name}) encerra I/O -> Estado BLOQUEADO -> PRONTO")

                # Preempção imediata se o processo desbloqueado tiver prioridade maior que o atual
                if current_proc is not None and p.priority < current_proc.priority:
                    print(
                        f"[{slice_start}ms - {t}ms] Executando PID {current_proc.pid} ({current_proc.name}) | "
                        f"Preemptado por Prioridade {p.priority} -> Volta p/ Fila P{current_proc.priority}"
                    )
                    current_proc.state = "PRONTO"
                    ready_queues[current_proc.priority].append(current_proc)
                    current_proc = None
                    quantum_used = 0

            # 2) Se a CPU estiver livre, seleciona o próximo processo da fila de maior prioridade
            if current_proc is None:
                best_prio = highest_ready_priority()
                if best_prio is not None:
                    if idle_start is not None:
                        print(f"[{idle_start}ms - {t}ms] CPU OCIOSA (Aguardando retorno de E/S)")
                        idle_start = None

                    next_proc = ready_queues[best_prio].popleft()
                    # Contabiliza troca de contexto quando a CPU alterna entre processos distintos
                    if last_pid is not None and last_pid != next_proc.pid:
                        context_switches += 1

                    current_proc = next_proc
                    current_proc.state = "EXECUTANDO"
                    slice_start = t
                    quantum_used = 0
                    last_pid = current_proc.pid

            # 3) Contabiliza 1ms de espera para processos na Fila de Pronto e de bloqueio para processos em E/S
            for q in ready_queues.values():
                for waiting_p in q:
                    waiting_p.waiting_time += 1
            for blocked_p in blocked_list:
                blocked_p.blocked_time += 1

            # 4) Se nenhum processo está pronto (todos bloqueados em I/O), CPU fica ociosa por 1ms
            if current_proc is None:
                if idle_start is None:
                    idle_start = t
                t += 1
                continue

            # 5) Executa 1ms de CPU para o processo atual
            cpu_busy_time += 1
            current_proc.executed_time += 1
            current_proc.remaining_burst -= 1
            quantum_used += 1

            # Atualiza referência dinâmica de página na RAM Virtual (silenciosamente) durante o tick
            if current_proc.proc_type == "normal" and current_proc.page_table:
                page_to_access = (current_proc.executed_time - 1) % len(current_proc.page_table)
                self.memory.virtual.access_page_step(current_proc, page_to_access, t + 1, verbose=False)

            next_t = t + 1

            # 6) Avalia eventos ao final do tick (Conclusão, Syscall de I/O ou Expiração de Quantum)
            if current_proc.remaining_burst == 0:
                current_proc.state = "CONCLUÍDO"
                current_proc.completion_time = next_t
                extra = f" (Fila P{current_proc.priority} VAZIA)" if priority_level_empty(current_proc.priority) else ""
                print(
                    f"[{slice_start}ms - {next_t}ms] Executando PID {current_proc.pid} ({current_proc.name}) | "
                    f"PID {current_proc.pid} CONCLUÍDO!{extra}"
                )
                current_proc = None
                quantum_used = 0
            else:
                # Verifica disparo de Syscall (agendada ou aleatória)
                sc = current_proc.syscall_config
                triggered_io = False
                if sc and not sc["triggered"]:
                    if sc["mode"] == "scheduled" and current_proc.executed_time == sc["at_ms"]:
                        triggered_io = True
                    elif sc["mode"] == "random" and random.random() < sc["prob"]:
                        triggered_io = True

                if triggered_io:
                    sc["triggered"] = True
                    dur = sc["duration_ms"]
                    current_proc.state = "BLOQUEADO"
                    current_proc.unblock_time = next_t + dur
                    blocked_list.append(current_proc)
                    # Registra o deslocamento de disco associado à Syscall
                    self.disk_scheduler.schedule_sstf([random.randint(0, 31)])
                    print(
                        f"[{slice_start}ms - {next_t}ms] Executando PID {current_proc.pid} ({current_proc.name}) | "
                        f"Dispara Syscall ({sc['name']}) -> Estado BLOQUEADO (até t={current_proc.unblock_time}ms)"
                    )
                    current_proc = None
                    quantum_used = 0
                elif quantum_used == quantum_ms:
                    # Quantum do Round-Robin expirou: processo retorna ao fim da fila de sua prioridade
                    current_proc.state = "PRONTO"
                    ready_queues[current_proc.priority].append(current_proc)
                    print(
                        f"[{slice_start}ms - {next_t}ms] Executando PID {current_proc.pid} ({current_proc.name}) | "
                        f"Quantum {quantum_ms}ms expirou -> Volta p/ Fila P{current_proc.priority}"
                    )
                    current_proc = None
                    quantum_used = 0

            t = next_t

        self.sim_clock_ms = t
        total_time = max(1, t)

        # --- RELATÓRIO FINAL DE MÉTRICAS DO ESCALONADOR ---
        print("\n================ MÉTRICAS FINAIS DO ESCALONADOR ================")
        border = "+------------------+------------+---------------+-----------+-----------+-------------------+---------------------+"
        print(border)
        print(
            f"| {'Processo':^16} | {'Prioridade':^10} | {'Tempo Chegada':^13} | "
            f"{'Burst CPU':^9} | {'Bloq. I/O':^9} | {'Tempo Espera (WT)':^17} | {'Turnaround Time(TAT)':^19} |"
        )
        print(border)

        total_wt = 0
        total_tat = 0
        for p in sorted(procs, key=lambda x: (x.priority, x.pid)):
            tat = p.completion_time - p.arrival_time
            wt = p.waiting_time  # Tempo exato aguardando CPU na Fila de Pronto (TAT = Burst + Bloq. I/O + WT)
            total_wt += wt
            total_tat += tat
            proc_label = f"PID {p.pid} ({p.name[:7]})"
            print(
                f"| {proc_label:<16} | {p.priority:^10} | {f'{p.arrival_time} ms':^13} | "
                f"{f'{p.burst_time} ms':^9} | {f'{p.blocked_time} ms':^9} | "
                f"{f'{wt} ms':^17} | {f'{tat} ms':^19} |"
            )

        print(border)

        n = len(procs)
        awt = total_wt / n
        att = total_tat / n
        cpu_util = (cpu_busy_time / total_time) * 100.0
        delta_hits = self.memory.virtual.page_hits - hits_before
        delta_faults = self.memory.virtual.page_faults - faults_before
        delta_swaps = self.memory.virtual.swap_outs - swaps_before

        print(f"\n- Tempo Médio de Espera (AWT)  : {awt:.2f} ms")
        print(f"- Tempo Médio de Retorno (ATT) : {att:.2f} ms")
        print(f"- Trocas de Contexto Totais    : {context_switches} troca(s)")
        print(f"- Utilização Global da CPU     : {cpu_util:.1f}% ({cpu_busy_time}ms ocupada / {total_time}ms totais)")
        print(f"- Memória Virtual na Rodada    : {delta_hits} HIT(s) | {delta_faults} PAGE FAULT(s) | {delta_swaps} SWAP-OUT(s)")
        print("================================================================")

    def print_lifecycle_table(self):
        """Exibe o estado atual do ciclo de vida (PCB) e perfil de I/O de todos os processos escalonáveis."""
        procs = self.get_schedulable_processes()
        print("\n--- CICLO DE VIDA DOS PROCESSOS (PCB / FILAS) ---")
        if not procs:
            print("  Nenhum processo escalonável cadastrado ainda.")
            print("  Use a opção 1 para criar um processo ou a opção 6 para carregar o cenário de teste.")
            return

        print(f"{'PID':<6} {'NOME':<16} {'PRIO':<6} {'TIPO':<10} {'BURST':<10} {'ESTADO':<12} {'PERFIL SYSCALL / I/O'}")
        for p in sorted(procs, key=lambda x: (x.priority, x.pid)):
            if not p.syscall_config:
                sc_str = "Nenhuma"
            elif p.syscall_config["mode"] == "scheduled":
                sc_str = f"{p.syscall_config['name']} @ {p.syscall_config['at_ms']}ms ({p.syscall_config['duration_ms']}ms)"
            else:
                sc_str = f"Aleatório ({int(p.syscall_config['prob']*100)}%)"
            burst_str = f"{p.remaining_burst}/{p.burst_time}ms"
            print(f"{p.pid:<6} {p.name:<16} {p.priority:<6} {p.proc_type:<10} {burst_str:<10} {p.state:<12} {sc_str}")


# =====================================================================
# CAMADA LÓGICA: SISTEMA DE ARQUIVOS (COM SEGURANÇA INTEGRADA)
# =====================================================================
class Node:
    """Representa um Arquivo ou Diretório com Atributos de Segurança"""
    def __init__(self, name, is_dir, parent=None, size_bytes=0, owner="root", group="admin", perms="rwxr-xr-x"):
        self.name = name
        self.is_dir = is_dir
        self.parent = parent
        self.children = {}
        self.size_bytes = size_bytes
        self.inode_block = None
        self.data_blocks = []

        self.owner = owner
        self.group = group
        self.permissions = perms
        self.is_encrypted = False
        self.integrity_hash = None
        self.full_path = self._build_path()

    def _build_path(self):
        if self.parent is None:
            return "/"
        if self.parent.name == "/":
            return "/" + self.name
        return self.parent.full_path + "/" + self.name


class FileSystem:
    PERMS_REGEX = re.compile(r"^[r-][w-][x-][r-][w-][x-][r-][w-][x-]$")

    def chmod(self, path, perms):
        """Altera as permissões de um arquivo ou diretório"""
        if not self.security.current_user:
            return print("Erro: Sessão não autenticada. Faça login primeiro.")

        node, _, _ = self._resolve_path(path)
        if not node:
            return print(f"Erro: Caminho '{path}' não encontrado.")

        if self.security.current_user != node.owner and not self.security.is_admin():
            return print(f"[NEGADO]: Apenas o proprietário ({node.owner}), root ou grupo admin podem alterar as permissões.")

        if not self.PERMS_REGEX.fullmatch(perms):
            return print("Erro: Formato inválido. Use 9 caracteres no padrão POSIX rwx (ex: rwxr-xr-x ou rw-r-----).")

        node.permissions = perms
        print(f"Permissões de '{path}' atualizadas para {perms}.")

    def __init__(self):
        self.security = SecurityManager()
        self.disk = Disk(total_blocks=32, block_size=4096)
        self.scheduler = DiskScheduler()
        self.raid = RAID5Controller()
        self.memory = MemoryManager(security=self.security)
        # Integração do novo módulo de processos, concorrência e escalonamento de CPU
        self.proc_manager = ProcessConcurrencyManager(self.memory, self.security, self.scheduler)

        self.root = Node("/", is_dir=True, owner="root", group="admin", perms="rwxr-xr-x")
        root_blocks = self.disk.allocate_blocks(1)
        if root_blocks:
            self.root.inode_block = root_blocks[0]
            self.disk.blocks[root_blocks[0]] = {"type": "[INODE]", "info": "'/'", "data_raw": ""}

        self._create_system_file()

    def _split_data_into_blocks(self, data_content):
        """Fatia o texto em blocos de no máximo block_size bytes UTF-8 sem corromper caracteres"""
        if not data_content:
            return [""]

        chunks = []
        current_chars = []
        current_bytes = 0

        for ch in data_content:
            ch_bytes = len(ch.encode("utf-8"))
            if current_chars and current_bytes + ch_bytes > self.disk.block_size:
                chunks.append("".join(current_chars))
                current_chars = [ch]
                current_bytes = ch_bytes
            else:
                current_chars.append(ch)
                current_bytes += ch_bytes

        if current_chars:
            chunks.append("".join(current_chars))

        return chunks

    def _create_system_file(self):
        sys_dir = Node("sistema", is_dir=True, parent=self.root, owner="root", group="admin", perms="rwxr-xr-x")
        self.root.children["sistema"] = sys_dir

        raw_data = "CONFIGURACAO_CRITICA_DO_SISTEMA"
        chunks = self._split_data_into_blocks(raw_data)
        blocks = self.disk.allocate_blocks(len(chunks) + 1)

        config = Node("config.sys", is_dir=False, parent=sys_dir, size_bytes=len(raw_data.encode("utf-8")),
                      owner="root", group="admin", perms="rwxr-x---")
        config.inode_block = blocks[0]
        config.data_blocks = blocks[1:]
        config.integrity_hash = self.security.generate_integrity_hash(raw_data)

        self.disk.blocks[config.inode_block] = {"type": "[INODE]", "info": "'/sistema/config.sys'", "data_raw": ""}
        for b_idx, chunk in zip(config.data_blocks, chunks):
            self.disk.blocks[b_idx] = {"type": "[DADO]", "info": "'/sistema/config.sys'", "data_raw": chunk}

        sys_dir.children["config.sys"] = config

    def _resolve_path(self, path):
        if path == "/" or not path:
            return self.root, None, None
        curr = self.root
        parts = [p for p in path.split("/") if p]
        for part in parts[:-1]:
            if part in curr.children and curr.children[part].is_dir:
                curr = curr.children[part]
            else:
                return None, None, None
        target = parts[-1]
        if target in curr.children:
            return curr.children[target], target, curr
        else:
            return None, target, curr

    def mkdir(self, path):
        if not self.security.current_user:
            print("Erro: Sessão não autenticada.")
            return

        node, missing, parent = self._resolve_path(path)
        if parent is None:
            return print("Erro: Caminho base não existe.")
        if node:
            return print(f"Erro: O diretório '{path}' já existe.")

        if not self.security.check_permission(parent, 1, "ESCRITA"):
            return

        new_dir = Node(missing, is_dir=True, parent=parent,
                       owner=self.security.current_user,
                       group=self.security.current_group,
                       perms="rwxr-xr-x")
        parent.children[missing] = new_dir
        print(f"> Diretório '{path}' criado com sucesso.")

    def create_file(self, path, data_content):
        if not self.security.current_user:
            return print("Erro: Sessão não autenticada. Faça login primeiro.")

        node, missing, parent = self._resolve_path(path)
        if parent is None:
            return print("Erro: Caminho base inválido.")
        if node:
            return print("Erro: O arquivo já existe.")
        if not self.security.check_permission(parent, 1, "ESCRITA"):
            return

        size_bytes = len(data_content.encode("utf-8"))
        chunks = self._split_data_into_blocks(data_content)
        blocks = self.disk.allocate_blocks(len(chunks) + 1)

        if not blocks:
            return print("Erro: Espaço insuficiente.")

        perms = "rwxr-xr-x" if self.security.is_admin() else "rw-r-----"

        new_file = Node(missing, is_dir=False, parent=parent, size_bytes=size_bytes,
                        owner=self.security.current_user, group=self.security.current_group, perms=perms)
        new_file.inode_block = blocks[0]
        new_file.data_blocks = blocks[1:]
        new_file.integrity_hash = self.security.generate_integrity_hash(data_content)

        self.disk.blocks[new_file.inode_block] = {"type": "[INODE]", "info": f"'{path}'", "data_raw": ""}
        for b_idx, chunk in zip(new_file.data_blocks, chunks):
            self.disk.blocks[b_idx] = {"type": "[DADO]", "info": f"'{path}'", "data_raw": chunk}

        parent.children[missing] = new_file
        self.scheduler.schedule_sstf(new_file.data_blocks)
        self.raid.write_data(missing, new_file.data_blocks)
        print(f"\n> Arquivo '{path}' criado por '{self.security.current_user}' ({len(chunks)} bloco(s) de dados). Integridade Hash registrada.")

    def read_file(self, path):
        if not self.security.current_user:
            return print("Erro: Sessão não autenticada. Faça login primeiro.")

        node, _, _ = self._resolve_path(path)
        if not node or node.is_dir:
            return print(f"Erro: Arquivo '{path}' não encontrado.")

        if not self.security.check_permission(node, 0, "LEITURA"):
            return

        print(f"\nLendo conteúdo de {path}...")
        for b_idx in node.data_blocks:
            data = self.disk.blocks[b_idx]["data_raw"]
            print(f"[Bloco {b_idx}]: {data}")

    def encrypt_file(self, path, key):
        if not self.security.current_user:
            return print("Erro: Sessão não autenticada. Faça login primeiro.")

        node, _, _ = self._resolve_path(path)
        if not node or node.is_dir:
            return print("Erro: Arquivo não encontrado.")
        if not self.security.check_permission(node, 1, "ESCRITA"):
            return

        if node.is_encrypted:
            return print("Arquivo já está criptografado.")

        print(f"Criptografando '{path}' com AES-256 (Simulado)...")
        for b_idx in node.data_blocks:
            raw = self.disk.blocks[b_idx]["data_raw"]
            cipher = self.security.encrypt_data(raw, key)
            self.disk.blocks[b_idx]["data_raw"] = cipher

        node.is_encrypted = True
        new_combined_data = "".join([self.disk.blocks[b]["data_raw"] for b in node.data_blocks])
        node.integrity_hash = self.security.generate_integrity_hash(new_combined_data)

        print(f"Arquivo '{path}' criptografado com sucesso.")
        print(f"Conteúdo gravado nos blocos físicos: \"{self.disk.blocks[node.data_blocks[0]]['data_raw']}\"")

    def antivirus_scan(self):
        print("\n[MÓDULO DE SEGURANÇA - VARREDURA DE INTEGRIDADE]")
        print("Analisando arquivos em busca de assinaturas maliciosas e hashes corrompidos...\n")

        files_scanned = 0

        def scan_node(n):
            nonlocal files_scanned
            if not n.is_dir:
                files_scanned += 1
                current_data = "".join([self.disk.blocks[b]["data_raw"] for b in n.data_blocks])
                current_hash = self.security.generate_integrity_hash(current_data)

                status_crypto = "Criptografado e " if n.is_encrypted else ""

                if current_hash == n.integrity_hash:
                    print(f"- {n.full_path:<30}: [OK - {status_crypto}Íntegro]")
                else:
                    print(f"- {n.full_path:<30}: [ALERTA] Hash do bloco difere do registro oficial!")
                    print("   >> Resultado: Possível modificação direta não autorizada no bloco do disco.\n")

            for child in n.children.values():
                scan_node(child)

        scan_node(self.root)
        print(f"\nVarredura concluída: {files_scanned} arquivo(s) analisado(s).")

    def corrupt_file_for_test(self, path):
        """Simula a invasão de um hacker alterando fisicamente o disco (Bypass do FS)"""
        node, _, _ = self._resolve_path(path)
        if node and not node.is_dir and node.data_blocks:
            self.disk.blocks[node.data_blocks[0]]["data_raw"] = "###PAYLOAD_MALICIOSO###"
            print(f"[!] HACK SIMULADO: Bloco físico do arquivo '{path}' adulterado por fora do Sistema de Arquivos.")
        else:
            print(f"Erro: Arquivo '{path}' não encontrado.")


# =====================================================================
# CLI - TECLA INSTANTÂNEA PARA NÚMEROS + COMANDO 'status' + SIM/NÃO
# =====================================================================
def ler_tecla_ou_comando(mensagem):
    """
    Se pressionar um número (0-9): retorna instantaneamente sem precisar de Enter.
    Se digitar um comando textual (ex: 'status'): lê até o Enter.
    """
    print(mensagem, end="", flush=True)

    if not sys.stdin.isatty():
        return input().strip().lower()

    if os.name == "nt":
        import msvcrt
        while True:
            ch = msvcrt.getwch()
            if ch in ("\x00", "\xe0"):  # Ignora teclas especiais
                msvcrt.getwch()
                continue
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch in ("\r", "\n", " "):
                continue
            if ch.isdigit():
                print(ch)
                return ch
            print(ch, end="", flush=True)
            resto = input()
            return (ch + resto).strip().lower()
    else:
        import tty
        import termios
        fd = sys.stdin.fileno()
        while True:
            old_settings = termios.tcgetattr(fd)
            try:
                tty.setraw(fd)
                ch = sys.stdin.read(1)
            finally:
                termios.tcsetattr(fd, termios.TCSADRAIN, old_settings)
            if ch == "\x03":
                raise KeyboardInterrupt
            if ch in ("\r", "\n", " "):
                continue
            if ch.isdigit():
                print(ch)
                return ch
            print(ch, end="", flush=True)
            resto = input()
            return (ch + resto).strip().lower()


def ler_campo(mensagem):
    """Lê um dado textual (pressiona Enter ao concluir o campo)"""
    valor = input(mensagem).strip()
    if not valor:
        print("⚠️  Operação cancelada: campo obrigatório não informado.")
        return None
    return valor


def ler_inteiro(mensagem, valor_padrao=None):
    """Lê um número inteiro positivo da CLI, aceitando um valor padrão se o usuário apenas der Enter."""
    raw = input(mensagem).strip()
    if not raw and valor_padrao is not None:
        return valor_padrao
    if not raw.isdigit() or int(raw) <= 0:
        print("⚠️  Valor inválido: informe um número inteiro maior que zero.")
        return None
    return int(raw)


def confirmar_sim_nao(mensagem):
    """Solicita confirmação explícita digitando sim ou não"""
    while True:
        resp = input(mensagem).strip().lower()
        if resp in ("sim", "s"):
            return True
        if resp in ("não", "nao", "n"):
            return False
        print("⚠️  Resposta inválida. Digite 'sim' ou 'não'.")


def exibir_submenu_status(fs):
    print("\nEscopo do Status: [1] Área Reservada \n[2] Memória Virtual \n[3] Análise Consolidada Completa")
    escopo_op = ler_tecla_ou_comando("Pressione 1, 2 ou 3: ")
    mapa_escopo = {"1": "reserved", "2": "virtual", "3": "all"}
    if escopo_op in mapa_escopo:
        fs.memory.memory_status(mapa_escopo[escopo_op])
    else:
        print("⚠️  Escopo inválido.")


def menu_seguranca(fs):
    while True:
        usuario = fs.security.current_user or "visitante"
        grupo_atual = fs.security.current_group or "nenhum"
        print("\n---------------------------------------------------------------------")
        print(f" 🔐 MÓDULO DE SEGURANÇA & USUÁRIOS  [Sessão: {usuario} ({grupo_atual}) | {fs.security.mode}]")
        print("---------------------------------------------------------------------")
        print("  1 - Login (Autenticar usuário)")
        print("  2 - Logout (Encerrar sessão)")
        print("  3 - Criar novo usuário (useradd - Apenas Admin/Root)")
        print("  4 - Alterar permissões (chmod)")
        print("  5 - Varredura de integridade / Antivírus (antivirus_scan)")
        print("  6 - Simular invasão no disco físico (hack_disk)")
        print("  7 - Criar novo grupo oficial (groupadd - Apenas Admin/Root)")
        print("  8 - Listar usuários e grupos cadastrados (users/groups)")
        print("  0 - Voltar ao menu principal")

        op = ler_tecla_ou_comando("\nPressione o nº da opção: ")
        if op == "0":
            break
        elif op == "status":
            exibir_submenu_status(fs)
        elif op == "1":
            user = ler_campo("Usuário: ")
            if not user:
                continue
            pwd = ler_campo(f"Senha para {user}: ")
            if not pwd:
                continue
            if fs.security.login(user, pwd):
                print(f"\nAutenticado com sucesso. Usuário: '{user}' | Grupo: '{fs.security.current_group}' | Modo: {fs.security.mode}")
            else:
                print("Falha na autenticação.")
        elif op == "2":
            fs.security.logout()
            print("Sessão encerrada.")
        elif op == "3":
            if not fs.security.is_admin():
                print("[NEGADO]: Operação restrita. Apenas usuários do grupo 'admin' ou 'root' podem criar usuários.")
                continue
            grupos_disp = ", ".join(sorted(fs.security.groups.keys()))
            print(f"Grupos oficiais disponíveis: {grupos_disp}")
            nome = ler_campo("Nome do novo usuário: ")
            if not nome:
                continue
            grupo = ler_campo("Grupo do usuário: ")
            if not grupo:
                continue
            senha = ler_campo("Senha: ")
            if not senha:
                continue
            fs.security.create_user(nome, grupo, senha)
        elif op == "4":
            caminho = ler_campo("Caminho do arquivo/diretório (ex: /docs/texto.txt): ")
            if not caminho:
                continue
            perm = ler_campo("Permissões (9 caracteres, ex: rwxr-xr-x): ")
            if not perm:
                continue
            fs.chmod(caminho, perm)
        elif op == "5":
            fs.antivirus_scan()
        elif op == "6":
            caminho = ler_campo("Caminho do arquivo para adulterar no disco físico: ")
            if not caminho:
                continue
            fs.corrupt_file_for_test(caminho)
        elif op == "7":
            if not fs.security.is_admin():
                print("[NEGADO]: Operação restrita. Apenas usuários do grupo 'admin' ou 'root' podem criar grupos.")
                continue
            nome_grupo = ler_campo("Nome do novo grupo: ")
            if not nome_grupo:
                continue
            desc = input("Descrição do grupo (opcional): ").strip()
            fs.security.create_group(nome_grupo, desc)
        elif op == "8":
            fs.security.list_groups()
            fs.security.list_users()
        else:
            print("⚠️  Opção inválida.")


def menu_arquivos(fs):
    while True:
        usuario = fs.security.current_user or "visitante"
        print("\n---------------------------------------------------------------------")
        print(f" 📁 MÓDULO DE SISTEMA DE ARQUIVOS   [Sessão: {usuario} | {fs.security.mode}]")
        print("---------------------------------------------------------------------")
        print("  1 - Criar diretório (mkdir)")
        print("  2 - Criar arquivo (create_file)")
        print("  3 - Ler arquivo (read_file)")
        print("  4 - Criptografar arquivo (encrypt_file)")
        print("  0 - Voltar ao menu principal")

        op = ler_tecla_ou_comando("\nPressione o nº da opção: ")
        if op == "0":
            break
        elif op == "status":
            exibir_submenu_status(fs)
        elif op == "1":
            caminho = ler_campo("Caminho do novo diretório (ex: /docs): ")
            if not caminho:
                continue
            fs.mkdir(caminho)
        elif op == "2":
            caminho = ler_campo("Caminho do novo arquivo (ex: /docs/texto.txt): ")
            if not caminho:
                continue
            conteudo = ler_campo("Conteúdo do arquivo: ")
            if not conteudo:
                continue
            fs.create_file(caminho, conteudo)
        elif op == "3":
            caminho = ler_campo("Caminho do arquivo para leitura: ")
            if not caminho:
                continue
            fs.read_file(caminho)
        elif op == "4":
            caminho = ler_campo("Caminho do arquivo para criptografar: ")
            if not caminho:
                continue
            chave = ler_campo("Chave de criptografia: ")
            if not chave:
                continue
            fs.encrypt_file(caminho, chave)
        else:
            print("⚠️  Opção inválida.")


def menu_memoria(fs):
    while True:
        usuario = fs.security.current_user or "visitante"
        print("\n---------------------------------------------------------------------")
        print(f" 🧠 GERENCIAMENTO DE MEMÓRIA HÍBRIDA [Sessão: {usuario} | {fs.security.mode} | Política: {fs.memory.virtual.policy}]")
        print("---------------------------------------------------------------------")
        print("  1 - Criar processo (create_process)")
        print("  2 - Encerrar processo (terminate_process)")
        print("  3 - Status da memória e fragmentação (ou digite 'status')")
        print("  4 - Compactar Área Reservada da RAM (memory_compact - Apenas Admin/Root)")
        print("  5 - Traduzir endereço lógico -> moldura (translate_address)")
        print("  6 - Executar passo da CPU / Page Fault (execute_step)")
        print("  7 - Alterar algoritmo de substituição (set_policy - Apenas Admin/Root)")
        print("  8 - Listar processos ativos (ps)")
        print("  0 - Voltar ao menu principal")

        op = ler_tecla_ou_comando("\nPressione o nº da opção (ou digite 'status'): ")
        if op == "0":
            break
        elif op == "1":
            if not fs.memory._require_auth():
                continue
            nome = ler_campo("Nome do processo (ex: Kernel_DiskDriver ou App_Navegador): ")
            if not nome:
                continue
            tamanho = ler_campo("Tamanho do processo (ex: 512KB, 10KB, 1MB): ")
            if not tamanho:
                continue
            print("Tipo do processo: [1] critical (Área Reservada - Admin/Root) | [2] normal/medium (Memória Virtual)")
            tipo_op = ler_tecla_ou_comando("Pressione 1 ou 2: ")
            mapa_tipo = {"1": "critical", "2": "normal"}
            if tipo_op not in mapa_tipo:
                print("⚠️  Tipo inválido.")
                continue
            proc = fs.memory.create_process(nome, tamanho, mapa_tipo[tipo_op])

            if proc and proc.proc_type == "normal":
                viu_algo = False
                if confirmar_sim_nao("Deseja visualizar o cálculo de páginas? (sim/não): "):
                    fs.memory.virtual.print_page_calculation(proc)
                    viu_algo = True
                if confirmar_sim_nao("Deseja visualizar a análise de fragmentação interna? (sim/não): "):
                    fs.memory.virtual.print_internal_fragmentation(proc)
                    viu_algo = True
                if not viu_algo:
                    print("Detalhes omitidos. Use o comando 'status' (ou opção 3) sempre que quiser consultá-los.")
            elif proc and proc.proc_type == "critical":
                print("Para ver o mapa completo e a fragmentação externa, use o comando 'status' (ou opção 3).")

        elif op == "2":
            if not fs.memory._require_auth():
                continue
            nome = ler_campo("Nome do processo a encerrar: ")
            if not nome:
                continue
            fs.memory.terminate_process(nome)
        elif op in ("3", "status"):
            exibir_submenu_status(fs)
        elif op == "4":
            fs.memory.memory_compact()
        elif op == "5":
            if not fs.memory._require_auth():
                continue
            proc = ler_campo("Nome do processo: ")
            if not proc:
                continue
            pag_str = ler_campo("Número da Página Lógica (ex: 0, 1, 2): ")
            if not pag_str:
                continue
            if not pag_str.isdigit():
                print("Erro: Informe um número inteiro válido para a página.")
                continue
            fs.memory.translate_address(proc, int(pag_str))
        elif op == "6":
            if not fs.memory._require_auth():
                continue
            proc = ler_campo("Nome do processo: ")
            if not proc:
                continue
            instrucao = ler_campo("Instrução (ex: LOAD_DATA Página 2) ou nº da página: ")
            if not instrucao:
                continue
            fs.memory.execute_step(proc, instrucao)
        elif op == "7":
            if not fs.memory._require_kernel("alterar a política de substituição de páginas"):
                continue
            print("Política: [1] LRU | [2] SECOND_CHANCE (Segunda Chance) | [3] FIFO")
            pol_op = ler_tecla_ou_comando("Pressione 1, 2 ou 3: ")
            mapa_pol = {"1": "LRU", "2": "SECOND_CHANCE", "3": "FIFO"}
            if pol_op in mapa_pol:
                fs.memory.set_policy(mapa_pol[pol_op])
            else:
                print("⚠️  Opção inválida.")
        elif op == "8":
            fs.memory.list_processes()
        else:
            print("⚠️  Opção inválida.")


def menu_processos_concorrencia(fs):
    """
    Menu dedicado ao novo grupo de ações: Gerenciamento de Processos e Concorrência.
    Cada um dos 4 exemplos solicitados está mapeado diretamente nas opções 1 a 4.
    """
    while True:
        usuario = fs.security.current_user or "visitante"
        qtd_procs = len(fs.proc_manager.get_schedulable_processes())
        print("\n---------------------------------------------------------------------")
        print(f" ⚙️  GERENCIAMENTO DE PROCESSOS & CONCORRÊNCIA [Sessão: {usuario} | Fila: {qtd_procs} proc(s)]")
        print("---------------------------------------------------------------------")
        print("  1 - Criar Processo com Perfil de I/O / Syscalls          (Exemplo 1)")
        print("  2 - Simular Execução com Referências a Páginas e RAM     (Exemplo 2)")
        print("  3 - Simular Bloqueio por Syscall e Mutex Concorrente     (Exemplo 3)")
        print("  4 - Escalonador Combinado (Prioridade + RR) e Métricas   (Exemplo 4)")
        print("  5 - Visualizar Ciclo de Vida e Filas de Processos (PCB)")
        print("  6 - Carregar Cenário de Teste Rápido (App_Web, App_Render, App_Calc)")
        print("  0 - Voltar ao menu principal")

        op = ler_tecla_ou_comando("\nPressione o nº da opção (ou digite 'status'): ")
        if op == "0":
            break
        elif op == "status":
            exibir_submenu_status(fs)

        # OPÇÃO 1 — Exemplo 1: Criação de Processos com Perfil de I/O (Syscalls Agendadas ou Aleatórias)
        elif op == "1":
            if not fs.memory._require_auth():
                continue

            nome = ler_campo("Nome do processo (ex: App_Web): ")
            if not nome:
                continue

            burst = ler_inteiro("Burst Time em ms (ex: 8): ")
            if burst is None:
                continue

            prioridade = ler_inteiro("Prioridade (1=Alta, 2=Baixa, 3=... [padrão 1]): ", valor_padrao=1)
            if prioridade is None:
                continue

            print("Tipo do processo: [1] normal (Memória Virtual) | [2] critical (Área Reservada - Admin/Root)")
            tipo_op = ler_tecla_ou_comando("Pressione 1 ou 2: ")
            mapa_tipo = {"1": "normal", "2": "critical"}
            if tipo_op not in mapa_tipo:
                print("⚠️  Tipo inválido.")
                continue
            proc_type = mapa_tipo[tipo_op]

            tamanho = input("Tamanho em memória (Enter para padrão 32KB): ").strip() or "32KB"

            # Escolha do perfil de I/O / Syscall embutida
            print("Perfil de Syscall/I/O: [1] Agendada | [2] Evento Aleatório (random) | [3] Nenhuma")
            io_op = ler_tecla_ou_comando("Pressione 1, 2 ou 3: ")
            syscall_cfg = None

            if io_op == "1":
                sc_name = input("Nome da Syscall (Enter para 'read_disk'): ").strip() or "read_disk"
                sc_at = ler_inteiro(f"Instante de disparo em ms (de 1 até {max(1, burst - 1)}): ")
                if sc_at is None:
                    continue
                if sc_at >= burst:
                    print("⚠️  Aviso: O instante de disparo é maior ou igual ao burst; a Syscall pode não disparar antes da conclusão.")
                sc_dur = ler_inteiro("Duração do bloqueio em ms (ex: 4): ")
                if sc_dur is None:
                    continue
                syscall_cfg = {
                    "mode": "scheduled",
                    "name": sc_name,
                    "at_ms": sc_at,
                    "duration_ms": sc_dur,
                    "triggered": False
                }
            elif io_op == "2":
                sc_dur = ler_inteiro("Duração do bloqueio aleatório em ms (Enter para 3): ", valor_padrao=3)
                if sc_dur is None:
                    continue
                syscall_cfg = {
                    "mode": "random",
                    "name": "io_random",
                    "prob": 0.40,
                    "duration_ms": sc_dur,
                    "triggered": False
                }
            elif io_op != "3":
                print("⚠️  Perfil de I/O inválido.")
                continue

            fs.proc_manager.create_process_with_io(
                name=nome,
                burst_ms=burst,
                priority=prioridade,
                proc_type=proc_type,
                size_str=tamanho,
                syscall_config=syscall_cfg
            )

        # OPÇÃO 2 — Exemplo 2: Simulação de Referências a Páginas e Atualização da RAM
        elif op == "2":
            if not fs.memory._require_auth():
                continue

            # Facilita o teste oferecendo o carregamento do cenário de exemplo se a fila estiver vazia
            if not fs.proc_manager.get_schedulable_processes():
                if confirmar_sim_nao("Nenhum processo de simulação encontrado. Carregar cenário de exemplo? (sim/não): "):
                    fs.proc_manager.load_demo_scenario()
                else:
                    continue

            fs.proc_manager.print_lifecycle_table()
            proc_name = ler_campo("\nNome do processo para simular (ex: App_Web): ")
            if not proc_name:
                continue

            steps = ler_inteiro("Número de passos de instrução (Enter para 3): ", valor_padrao=3)
            if steps is None:
                continue

            seq_raw = input("Sequência opcional de páginas separadas por vírgula (ex: 2,7,4 ou Enter para aleatório): ").strip()
            page_seq = None
            if seq_raw:
                parts = [p.strip() for p in seq_raw.split(",") if p.strip()]
                if all(p.isdigit() for p in parts):
                    page_seq = [int(p) for p in parts]
                else:
                    print("⚠️  Sequência inválida. Usando referências dinâmicas automáticas.")

            fs.proc_manager.run_memory_simulation(proc_name, steps=steps, page_sequence=page_seq)

        # OPÇÃO 3 — Exemplo 3: Bloqueio Automático por Syscall Embutida e Mutex Concorrente
        elif op == "3":
            if not fs.memory._require_auth():
                continue

            if not fs.proc_manager.get_schedulable_processes():
                if confirmar_sim_nao("Nenhum processo encontrado. Carregar cenário de exemplo (App_Web e App_Render)? (sim/não): "):
                    fs.proc_manager.load_demo_scenario()
                else:
                    continue

            fs.proc_manager.print_lifecycle_table()
            p_io_name = input("\nProcesso com Syscall agendada (Enter para seleção automática): ").strip() or None
            p_mtx_name = input("Processo para concorrência de Threads/Mutex (Enter para seleção automática): ").strip() or None
            recurso = input("Nome da Região Crítica / Mutex (Enter para 'Buffer_Video'): ").strip() or "Buffer_Video"

            fs.proc_manager.simulate_syscall_and_mutex(
                syscall_proc_name=p_io_name,
                mutex_proc_name=p_mtx_name,
                resource_name=recurso
            )

        # OPÇÃO 4 — Exemplo 4: Escalonamento Combinado (Prioridades + Round-Robin) e Métricas
        elif op == "4":
            if not fs.memory._require_auth():
                continue

            if not fs.proc_manager.get_schedulable_processes():
                if confirmar_sim_nao("Fila de pronto vazia. Carregar cenário de exemplo (App_Web, App_Render, App_Calc)? (sim/não): "):
                    fs.proc_manager.load_demo_scenario()
                else:
                    continue

            quantum = ler_inteiro("Informe o Quantum do Round-Robin em ms (Enter para 2): ", valor_padrao=2)
            if quantum is None:
                continue

            fs.proc_manager.run_priority_rr_scheduler(quantum_ms=quantum)

        # OPÇÃO 5 — Visualizar Ciclo de Vida e PCB dos Processos
        elif op == "5":
            fs.proc_manager.print_lifecycle_table()

        # OPÇÃO 6 — Carregar Cenário de Teste Rápido
        elif op == "6":
            fs.proc_manager.load_demo_scenario()

        else:
            print("⚠️  Opção inválida.")


if __name__ == "__main__":
    fs = FileSystem()
    print("🔐 Simulador de Sistema Operacional 🔐")
    print("Usuários padrão disponíveis para teste:")
    print("  • root   (grupo: admin | senha: root123)")
    print("  • carlos (grupo: devs  | senha: senha123)")

    try:
        while True:
            usuario = fs.security.current_user or "visitante"
            print("\n=====================================================================")
            print(f" 💻 MENU PRINCIPAL DO SO            [Sessão: {usuario} | {fs.security.mode}]")
            print("=====================================================================")
            print("  1 - Segurança e Usuários (Login, ACL, Antivírus)")
            print("  2 - Sistema de Arquivos (Diretórios, Arquivos, Criptografia)")
            print("  3 - Gerenciamento de Memória Híbrida (RAM Reservada & Virtual)")
            print("  4 - Gerenciamento de Processos e Concorrência (I/O, Mutex, Escalonador)")
            print("  0 - Sair do simulador")
            print("  * Dica: digite 'status' + Enter a qualquer momento para ver a memória")
            print("=====================================================================")

            op = ler_tecla_ou_comando("Pressione o nº da opção (ou digite 'status'): ")
            if op == "0":
                print("Encerrando o simulador...")
                break
            elif op == "status":
                exibir_submenu_status(fs)
            elif op == "1":
                menu_seguranca(fs)
            elif op == "2":
                menu_arquivos(fs)
            elif op == "3":
                menu_memoria(fs)
            elif op == "4":
                menu_processos_concorrencia(fs)
            else:
                print("⚠️  Opção inválida.")
    except KeyboardInterrupt:
        print("\nSimulador encerrado pelo usuário.")
    except Exception as e:
        print(f"\nErro inesperado: {e}")