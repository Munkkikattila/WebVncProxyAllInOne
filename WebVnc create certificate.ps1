$ip = "192.168.1.118"
$cert = New-SelfSignedCertificate `
  -Subject "CN=WebVNC Proxy" `
  -DnsName @("localhost", $ip) `
  -KeyAlgorithm RSA `
  -KeyLength 2048 `
  -KeyExportPolicy Exportable `
  -KeyUsage DigitalSignature, KeyEncipherment `
  -TextExtension @("2.5.29.37={text}1.3.6.1.5.5.7.3.1") `
  -CertStoreLocation "Cert:\CurrentUser\My" `
  -NotAfter (Get-Date).AddYears(95)

$pwd = ConvertTo-SecureString "webvnc" -AsPlainText -Force
Export-PfxCertificate -Cert $cert -FilePath "C:\Prog\app\vnc\WebVncCert.pfx" -Password $pwd | Out-Null
Remove-Item -Path ("Cert:\CurrentUser\My\" + $cert.Thumbprint) -Force