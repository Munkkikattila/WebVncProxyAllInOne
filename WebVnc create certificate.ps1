$ip = "192.168.1.118"
$password = "webvnc"

$cert = New-SelfSignedCertificate `
    -Subject "CN=$ip" `
    -TextExtension @(
        "2.5.29.17={text}IPAddress=$ip&DNS=localhost",
        "2.5.29.37={text}1.3.6.1.5.5.7.3.1"
    ) `
    -KeyAlgorithm RSA `
    -KeyLength 2048 `
    -HashAlgorithm SHA256 `
    -KeyUsage DigitalSignature,KeyEncipherment `
    -KeyExportPolicy Exportable `
    -CertStoreLocation "Cert:\CurrentUser\My" `
    -NotAfter (Get-Date).AddYears(2)

$securePassword = ConvertTo-SecureString $password -AsPlainText -Force

Export-PfxCertificate `
    -Cert $cert `
    -FilePath "WebVncCert.pfx" `
    -Password $securePassword

Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)"
