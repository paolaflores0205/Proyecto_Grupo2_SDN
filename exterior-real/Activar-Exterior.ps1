$ErrorActionPreference = 'Stop'
$stage = 'g2-exterior-real-20261213'
$nodes = @(
    @{ Name='gw'; Target='ubuntu@10.20.12.231'; Jump=$false },
    @{ Name='h4'; Target='ubuntu@192.168.0.24'; Jump=$true },
    @{ Name='h5'; Target='ubuntu@192.168.0.25'; Jump=$true },
    @{ Name='app'; Target='ubuntu@192.168.0.20'; Jump=$true }
)
foreach ($node in $nodes) {
    Write-Host "Configurando $($node.Name). La contraseña de sudo se introduce en esta terminal."
    $sshArgs = @('-tt','-o','ConnectTimeout=6','-o','StrictHostKeyChecking=yes')
    if ($node.Jump) { $sshArgs += @('-J','ubuntu@10.20.12.231') }
    $sshArgs += @($node.Target, "sudo /usr/bin/python3 /home/ubuntu/$stage/install_exterior.py $($node.Name) --apply")
    & ssh.exe @sshArgs
    if ($LASTEXITCODE -ne 0) { throw "No se completó $($node.Name). Conserva la salida para revisar el error." }
}
Write-Host 'Instalación completada. Iniciando las cuatro entradas del hotspot.'
Push-Location $PSScriptRoot
try { & py -3 -B (Join-Path $PSScriptRoot 'wifi_exterior.py') }
finally { Pop-Location }
