@echo off
REM Script de deploy para Oracle Cloud (execute no Windows)
REM Uso: deploy-oci.bat <IP-VM>

if "%~1"=="" (
    echo Uso: deploy-oci.bat ^<IP-VM^>
    echo Exemplo: deploy-oci.bat 129.153.xx.xx
    exit /b 1
)

set VM_IP=%~1
set VM_USER=ubuntu
set REMOTE_DIR=/home/ubuntu/durtone

echo 🚀 Deploying DurtOne to OCI VM %VM_IP%...

echo.
echo 📦 Step 1: Preparando VM...
ssh %VM_USER%@%VM_IP% "bash -s" < scripts\oci-deploy\setup-oci-vm.sh

echo.
echo 📤 Step 2: Copiando código...
scp -r . %VM_USER%@%VM_IP%:%REMOTE_DIR%/

echo.
echo 🔧 Step 3: Configurando .env.oci...
ssh %VM_USER%@%VM_IP% "cd %REMOTE_DIR% && cp .env.oci.example .env.oci && echo ⚠️  Edite .env.oci com suas credenciais!"

echo.
echo 🐳 Step 4: Buildando containers...
ssh %VM_USER%@%VM_IP% "cd %REMOTE_DIR% && docker compose -f docker-compose.oci.yml build --no-cache"

echo.
echo 🚀 Step 5: Iniciando serviços...
ssh %VM_USER%@%VM_IP% "cd %REMOTE_DIR% && docker compose -f docker-compose.oci.yml up -d"

echo.
echo ✅ Deploy concluído!
echo.
echo 🌐 Acesse:
echo    Dashboard: http://%VM_IP%:3001
echo    API:       http://%VM_IP%:3000
echo    DurtWall:  http://%VM_IP%:8090
echo.
echo ⚠️  Lembre-se de configurar .env.oci na VM:
echo    ssh %VM_USER%@%VM_IP% "nano %REMOTE_DIR%/.env.oci"
