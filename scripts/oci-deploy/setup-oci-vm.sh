#!/bin/bash
# Script de setup para Oracle Cloud Free Tier VM
# Execute via SSH: ssh ubuntu@<IP> 'bash -s' < setup-oci-vm.sh

set -e

echo "🚀 Configurando VM para DurtOne..."

# 1. Atualizar sistema
echo "📦 Atualizando sistema..."
sudo apt update && sudo apt upgrade -y

# 2. Instalar Docker
echo "🐳 Instalando Docker..."
curl -fsSL https://get.docker.com | sh
sudo usermod -aG docker ubuntu

# 3. Instalar Docker Compose plugin
echo "🔧 Instalando Docker Compose..."
sudo apt install docker-compose-plugin -y

# 4. Configurar firewall
echo "🔥 Configurando firewall..."
sudo ufw allow 22/tcp
sudo ufw allow 80/tcp
sudo ufw allow 443/tcp
sudo ufw allow 8090/tcp
sudo ufw --force enable

# 5. Criar diretório de deploy
echo "📁 Criando diretório..."
mkdir -p ~/durtone
cd ~/durtone

# 6. Clonar repo (descomente se usar Git)
# git clone https://github.com/seu-usuario/durtone.git .

echo ""
echo "✅ Setup concluído!"
echo ""
echo "Próximos passos:"
echo "1. Copie o repo para ~/durtone (via SCP ou Git)"
echo "2. Configure .env.oci"
echo "3. Execute: docker compose -f docker-compose.oci.yml --env-file .env.oci up -d"
echo ""
echo "Para copiar via SCP (execute no seu computador local):"
echo "  scp -r c:\\Users\\duart\\durtone\\* ubuntu@<IP>:/home/ubuntu/durtone/"
