# Build estático multi-arch do DurtWall (Go) — linux/amd64 e linux/arm64.
# Uso (a partir da raiz): powershell -File scripts/build-durtwall.ps1
# Output: apps/durtwall/durtwall-linux-{amd64,arm64} (gitignored)

$ErrorActionPreference = 'Stop'
$targets = @('linux/amd64', 'linux/arm64')

Push-Location apps/durtwall
try {
    foreach ($target in $targets) {
        $goos, $goarch = $target -split '/'
        $output = "durtwall-$goos-$goarch"
        Write-Host "== building $target -> $output"
        $env:GOOS = $goos
        $env:GOARCH = $goarch
        $env:CGO_ENABLED = '0'
        go build -trimpath -ldflags '-s -w' -o $output .
        if ($LASTEXITCODE -ne 0) { throw "go build failed for $target (exit $LASTEXITCODE)" }
    }
} finally {
    Remove-Item Env:GOOS, Env:GOARCH, Env:CGO_ENABLED -ErrorAction SilentlyContinue
    Pop-Location
}
