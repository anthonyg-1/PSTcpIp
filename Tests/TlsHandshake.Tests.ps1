#requires -Version 7.4.2
#requires -Modules @{ModuleName = 'Pester'; ModuleVersion = '4.10.1'}

Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'PSTcpIp/PSTcpIp.psd1') -Force

Describe 'TLS probes on loopback' {
    InModuleScope PSTcpIp {
        It 'finishes certificate and protocol probes when a TCP peer never replies' {
            $listener = [System.Net.Sockets.TcpListener]::new([ipaddress]::Loopback, 0)
            $listener.Start()
            $port = $listener.LocalEndpoint.Port
            # Bound even a regression that prevents TLS cancellation. Stopping the
            # listener from this runspace releases every queued connection on timeout.
            $job = Start-ThreadJob -ArgumentList $port, (Get-Module PSTcpIp).Path -ScriptBlock {
                param($port, $path)
                Import-Module $path
                & (Get-Module PSTcpIp) {
                    param($port)
                    try {
                        Invoke-TlsCertificateHandshake -HostName '127.0.0.1' -Port $port -TimeoutMilliseconds 150
                    }
                    catch { $_.Exception.GetBaseException().Message }
                    Test-TlsVersion -HostName '127.0.0.1' -Port $port -ReadTimeout 150
                } $port
            }
            try {
                (Wait-Job $job -Timeout 15).State | Should -Be 'Completed'
                $output = @(Receive-Job $job -ErrorAction Stop)
                $output.Count | Should -Be 2
                $output[1].Tls12 | Should -Be $false
            }
            finally {
                $listener.Stop()
                Remove-Job $job -Force
            }
        }

        It 'captures the certificate chain and detects a successful TLS 1.2 handshake' {
            $listener = [System.Net.Sockets.TcpListener]::new([ipaddress]::Loopback, 0)
            $listener.Start()
            $port = $listener.LocalEndpoint.Port
            # Schannel needs a persisted server credential. Use a temporary user
            # certificate on Windows and remove its private key during teardown.
            $rsa = $null
            if ($IsWindows) {
                $cert = New-SelfSignedCertificate -DnsName localhost -CertStoreLocation Cert:\CurrentUser\My -KeyAlgorithm RSA
            }
            else {
                $rsa = [System.Security.Cryptography.RSA]::Create(2048)
                $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                    'CN=localhost', $rsa, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $cert = $request.CreateSelfSigned([datetimeoffset]::Now.AddDays(-1), [datetimeoffset]::Now.AddDays(1))
            }
            $server = Start-ThreadJob -ArgumentList $listener, $cert -ScriptBlock {
                param($listener, $cert)
                while ($true) {
                    try { $client = $listener.AcceptTcpClient() } catch { break }
                    $stream = [System.Net.Security.SslStream]::new($client.GetStream())
                    try { $stream.AuthenticateAsServer($cert, $false, [System.Security.Authentication.SslProtocols]::Tls12, $false) }
                    catch { } # Other protocol attempts should fail.
                    finally { $stream.Dispose(); $client.Dispose() }
                }
            }
            try {
                $result = Invoke-TlsCertificateHandshake -HostName '127.0.0.1' -Port $port -TimeoutMilliseconds 3000
                $result.Certificate.Thumbprint | Should -Be $cert.Thumbprint
                $result.CertificateChain[0].Thumbprint | Should -Be $cert.Thumbprint
                $versions = Test-TlsVersion -HostName '127.0.0.1' -Port $port -ReadTimeout 2000
                $versions.Tls12 | Should -Be $true
                $versions.Tls13 | Should -Be $false
            }
            finally {
                $listener.Stop()
                Remove-Job $server -Force
                if ($IsWindows) { Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)" -DeleteKey }
                $cert.Dispose()
                if ($rsa) { $rsa.Dispose() }
            }
        }
    }
}

Describe 'Get-TlsInformation certificate trust policy' {
    InModuleScope PSTcpIp {
        Mock Test-TcpConnection { [pscustomobject]@{ Connected = $true; IPAddress = '127.0.0.1' } }
        Mock Get-HttpResponseHeader { @{} }
        Mock Test-TlsVersion { [pscustomobject]@{} }
        Mock Get-TlsCertificate {
            $rsa = [System.Security.Cryptography.RSA]::Create(2048)
            try {
                $request = [System.Security.Cryptography.X509Certificates.CertificateRequest]::new(
                    'CN=localhost', $rsa, 'SHA256', [System.Security.Cryptography.RSASignaturePadding]::Pkcs1)
                $request.CreateSelfSigned([datetimeoffset]::Now.AddDays(-1), [datetimeoffset]::Now.AddDays(1))
            } finally { $rsa.Dispose() }
        }
        Mock Test-TlsCertificateTrust { $false }

        It 'uses <Mode> revocation checking when <Case>' -TestCases @(
            @{ Case = 'omitted'; Options = @{}; Mode = 'NoCheck' }
            @{ Case = 'explicitly false'; Options = @{ EnableRevocationCheck = $false }; Mode = 'NoCheck' }
            @{ Case = 'enabled'; Options = @{ EnableRevocationCheck = $true }; Mode = 'Online' }
        ) {
            param($Case, $Options, $Mode)
            $result = Get-TlsInformation -HostName localhost @Options
            $result.CertificateIsTrusted | Should -Be $false
            Assert-MockCalled Test-TlsCertificateTrust -Times 1 -Exactly -Scope It -ParameterFilter {
                $RevocationMode -eq $Mode -and $CertificateChain[0].Subject -eq 'CN=localhost'
            }
        }
    }
}
