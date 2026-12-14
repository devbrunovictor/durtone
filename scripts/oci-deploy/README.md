# Deploy DurtOne no Oracle Cloud Free Tier

## Arquitetura

```
┌─────────────────────────────────────────────┐
│  OCI Always Free VM (ARM - Ampere A1)       │
│  4 OCPU / 24GB RAM / 200GB boot volume      │
│                                              │
│  ┌──────────┐  ┌──────────┐  ┌──────────┐  │
│  │ DurtWall │→ │   API    │→ │ Postgres │  │
│  │  :8090   │  │  :3000   │  │  :5432   │  │
│  └──────────┘  └────┬─────┘  └──────────┘  │
│                     │                        │
│  ┌──────────┐  ┌────▼─────┐  ┌──────────┐  │
│  │ Guardian │  │Dashboard │  │  Redis   │  │
│  │  worker  │  │  :3001   │  │  :6379   │  │
│  └──────────┘  └──────────┘  └──────────┘  │
│  ┌──────────┐                               │
│  │  Scope   │                               │
│  │  worker  │                               │
│  └──────────┘                               │
└─────────────────────────────────────────────┘
         │
         ▼ (IP público via OCI LB ou DNS)
    https://durtone.seudominio.com
```

## Pré-requisitos

1. **Conta Oracle Cloud Free Tier** (oracle.com/cloud/free)
2. **Docker** instalado localmente
3. **Chave SSH** gerada
4. **Domínio** (opcional — pode usar IP direto para teste)

## Passo 1: Criar a VM (ARM Ampere A1)

### Via Console (recomendado para primeiro deploy)

1. Acesse [cloud.oracle.com](https://cloud.oracle.com)
2. Compute → Instances → Create Instance
3. Configurações:
   - **Name**: `durtone-prod`
   - **Image**: Ubuntu 22.04 (ou Oracle Linux 8)
   - **Shape**: VM.Standard.A1.Flex (ARM)
   - **OCPU**: 4 (máximo free tier)
   - **Memory**: 24 GB (máximo free tier)
   - **Boot Volume**: 200 GB (máximo free tier)
   - **VNIC**: Pública
   - **SSH Keys**: Cole sua chave pública
4. Anote o **IP público** da instância

### Via OCI CLI (se instalado)

```bash
# Instalar OCI CLI
bash -c "$(curl -L https://raw.githubusercontent.com/oracle/oci-cli/master/scripts/install/install.sh)"

# Configurar
oci setup config

# Criar VM
oci compute instance launch \
  --compartment-id <OCID> \
  --display-name durtone-prod \
  --shape VM.Standard.A1.Flex \
  --shape-config '{"ocpus": 4, "memoryInGBs": 24}' \
  --image-id <OCID-UBUNTU-2204> \
  --ssh-authorized-keys-file ~/.ssh/id_rsa.pub \
  --subnet-id <OCID-SUBNET> \
  --assign-public-ip true
```

## Passo 2: Preparar o Deploy

### No seu computador local

```bash
# 1. Copie os arquivos de deploy para o repo
cp -r scripts/oci-deploy/ .

# 2. Gere os secrets
openssl rand -base64 32  # CREDENTIAL_ENCRYPTION_KEY
openssl rand -base64 32  # EDGE_FLEET_TOKEN

# 3. Edite o arquivo de env
cp .env.oci.example .env.oci
# Preencha com suas credenciais do Supabase e os secrets gerados
```

## Passo 3: Deploy na VM

```bash
# 1. Conecte-se via SSH
ssh ubuntu@<IP-PUBLICO>

# 2. Instale Docker
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker ubuntu

# 3. Instale Docker Compose
sudo apt install docker-compose-plugin -y

# 4. Clone o repo (ou copie via SCP)
git clone https://github.com/seu-usuario/durtone.git
cd durtone

# 5. Configure as variáveis de ambiente
cp .env.oci.example .env.oci
nano .env.oci

# 6. Suba tudo
docker compose -f docker-compose.oci.yml --env-file .env.oci up -d

# 7. Verifique
docker compose -f docker-compose.oci.yml ps
curl http://localhost:3000/health
```

## Passo 4: Configurar Domínio (opcional)

### Opção A: IP direto
- Acesse `http://<IP-PUBLICO>:3001` para o dashboard
- Acesse `http://<IP-PUBLICO>:3000` para a API

### Opção B: Cloudflare (gratuito)
1. Cadastre seu domínio no Cloudflare
2. Aponte para o IP da VM
3. Ative SSL/TLS (Full)
4. Configure DNS:
   - `A` → `durtone.seudominio.com` → `<IP-VM>`
   - `A` → `api.seudominio.com` → `<IP-VM>`

### Opção C: Let's Encrypt (sem Cloudflare)
```bash
# Instale Certbot
sudo apt install certbot -y

# Obtenha certificado
sudo certbot certonly --standalone -d durtone.seudominio.com -d api.seudominio.com
```

## Passo 5: Configurar Firewall

### No OCI Console
1. Networking → Virtual Cloud Networks → Seu VCN
2. Security Lists → Adicione regras:
   - **Ingress**: Port 80 (HTTP), 443 (HTTPS), 8090 (DurtWall)
   - **Egress**: Todas (para conexões externas)

### Na VM
```bash
# UFW
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8090/tcp
sudo ufw enable
```

## Comandos Úteis

```bash
# Ver logs
docker compose -f docker-compose.oci.yml logs -f api
docker compose -f docker-compose.oci.yml logs -f dashboard

# Reiniciar
docker compose -f docker-compose.oci.yml restart

# Atualizar
git pull
docker compose -f docker-compose.oci.yml build --no-cache
docker compose -f docker-compose.oci.yml up -d

# Parar tudo
docker compose -f docker-compose.oci.yml down

# Backup do Postgres
docker exec durtone-postgres pg_dump -U postgres durtone > backup.sql
```

## Limitações do Free Tier

| Recurso | Limite | Uso DurtOne |
|---------|--------|-------------|
| OCPU | 4 ARM | API + workers |
| RAM | 24 GB | ~8 GB usado |
| Boot Volume | 200 GB | ~20 GB usado |
| Network | 10 TB/mês | Suficiente |
| Domínios | 50 | Suficiente |

## Troubleshooting

### API não inicia
```bash
docker compose -f docker-compose.oci.yml logs api
# Verifique se DATABASE_URL está correto
```

### Dashboard não acessível
```bash
# Verifique se a porta está aberta no OCI Console
# Security Lists → Ingress Rules
```

### Postgres lotando
```bash
# Verifique uso de RAM
free -h
docker stats
```
