@echo off
REM Script de verificação de status do deploy OCI
REM Uso: check-oci.bat <IP-VM>

if "%~1"=="" (
    echo Uso: check-oci.bat ^<IP-VM^>
    exit /b 1
)

set VM_IP=%~1
set VM_USER=ubuntu

echo 🔍 Verificando status do DurtOne em %VM_IP%...

echo.
echo ─── Containers ─────────────────────────────────────────
ssh %VM_USER%@%VM_IP% "docker ps --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'"

echo.
echo ─── Health Checks ──────────────────────────────────────
curl -s http://%VM_IP%:3000/health
echo.
curl -s -o NUL -w "Dashboard: HTTP %%{http_code}\n" http://%VM_IP%:3001
curl -s -o NUL -w "DurtWall:  HTTP %%{http_code}\n" http://%VM_IP%:8090

echo.
echo ─── Logs (últimas 5 linhas) ────────────────────────────
ssh %VM_USER%@%VM_IP% "cd /home/ubuntu/durtone && docker compose -f docker-compose.oci.yml logs --tail=5 api 2>/dev/null"
