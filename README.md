Get-Clipboard | Set-Content -Path "README.md" -Encoding UTF8; Write-Host "Da ghi README.md! Kich thuoc: $((Get-Item README.md).Length) bytes" -ForegroundColor Green
