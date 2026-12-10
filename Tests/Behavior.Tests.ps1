#requires -Version 7.4.2
#requires -Modules @{ModuleName = 'Pester'; ModuleVersion = '4.10.1'}

Import-Module (Join-Path (Split-Path $PSScriptRoot -Parent) 'PSTcpIp/PSTcpIp.psd1') -Force

Describe 'HTTP response header behavior' {
    InModuleScope PSTcpIp {
        Mock Test-TcpConnection {
            [PSCustomObject]@{ Connected = $true; IPAddress = '192.0.2.10' }
        }
        Mock Invoke-WebRequest {
            [PSCustomObject]@{
                Headers = @{ Server = @('Microsoft-IIS/10.0'); 'X-Powered-By' = @('ASP.NET'); StatusCode = 'custom'; HostName = 'from-response' }
                StatusCode = 200
            }
        }

        It 'forwards custom Host and other request headers' {
            $result = Get-HttpResponseHeader -Uri 'http://192.0.2.10/' -Headers @{ Host = 'site.example'; 'X-Test' = 'value' }
            $result.Server | Should -Be 'Microsoft-IIS/10.0'
            Assert-MockCalled Invoke-WebRequest -Times 1 -Exactly -Scope It -ParameterFilter {
                $Headers.Host -eq 'site.example' -and $Headers['X-Test'] -eq 'value'
            }
        }

        It 'does not add metadata or change output type for false switches' {
            $result = Get-HttpResponseHeader -Uri 'https://site.example/' -AsHashtable:$false -IncludeTargetInformation:$false -IncludeHttpStatusCode:$false
            ($result -is [PSCustomObject]) | Should -Be $true
            $result.HostName | Should -Be 'from-response'
            $result.StatusCode | Should -Be 'custom'
        }

        It 'returns requested metadata and a hashtable when switches are true' {
            $result = Get-HttpResponseHeader -Uri 'https://site.example/' -AsHashtable -IncludeTargetInformation -IncludeHttpStatusCode
            ($result -is [hashtable]) | Should -Be $true
            $result.HostName | Should -Be 'site.example'
            $result.IPAddress | Should -Be '192.0.2.10'
            $result.StatusCode | Should -Be 200
        }

        It 'rejects non-HTTP URIs without making a TCP connection' {
            { Get-HttpResponseHeader -Uri 'ftp://site.example/' -ErrorAction Stop } | Should -Throw
            Assert-MockCalled Test-TcpConnection -Times 0 -Exactly -Scope It
        }
    }
}

Describe 'IP address pipeline behavior' {
    It 'validates each piped address' {
        $result = @('192.0.2.10', 'invalid', '::1' | Test-IPAddress)
        $result.Count | Should -Be 3
        $result[0] | Should -Be $true
        $result[1] | Should -Be $false
        $result[2] | Should -Be $true
    }
}

Describe 'TCP result filtering' {
    InModuleScope PSTcpIp {
        It 'returns failed connections when ShowConnectedOnly is explicitly false' {
            # A bound, non-listening local socket avoids external DNS and traffic.
            $socket = [System.Net.Sockets.Socket]::new([System.Net.Sockets.AddressFamily]::InterNetwork, [System.Net.Sockets.SocketType]::Stream, [System.Net.Sockets.ProtocolType]::Tcp)
            try {
                $socket.Bind([System.Net.IPEndPoint]::new([System.Net.IPAddress]::Loopback, 0))
                $port = $socket.LocalEndPoint.Port
                $result = @(Test-TcpConnection -DNSHostName '127.0.0.1' -Port $port -ShowConnectedOnly:$false)
                $result.Count | Should -Be 1
                $result[0].Connected | Should -Be $false
                @(Test-TcpConnection -DNSHostName '127.0.0.1' -Port $port -ShowConnectedOnly).Count | Should -Be 0
            }
            finally {
                $socket.Dispose()
            }
        }
    }
}

Describe 'Web crawler behavior' {
    InModuleScope PSTcpIp {
        Mock Test-TcpConnection { $true }
        Mock Resolve-DNSHostName { '192.0.2.10' }
        Mock Get-Date { [datetime]'2026-12-10T00:00:00Z' }
        Mock New-TimeSpan { [timespan]::FromMilliseconds(1250) }
        Mock Invoke-WebRequest {
            $webSession = [Microsoft.PowerShell.Commands.WebRequestSession]::new()
            Set-Variable -Name websession -Value $webSession -Scope 1
            $links = if ($Uri.AbsolutePath -eq '/') { @(@{ href = '/child' }) } else { @() }
            [PSCustomObject]@{ StatusCode = 200; StatusDescription = 'OK'; Headers = @{ Server = @('test') }; Content = 'page'; Links = $links }
        }

        It 'reports total elapsed milliseconds including whole seconds' {
            $result = Invoke-WebCrawl -BaseUri 'https://site.example/' -Depth 1
            $result.ResponseTimeInMilliseconds | Should -Be 1250
        }

        It 'omits page content when IncludeContent is explicitly false' {
            $result = Invoke-WebCrawl -BaseUri 'https://site.example/' -Depth 1 -IncludeContent:$false
            $result.PSObject.Properties.Name | Should -Not -Contain 'Content'
        }

        It 'preserves custom headers and content selection on child requests' {
            $result = @(Invoke-WebCrawl -BaseUri 'https://site.example/' -Depth 2 -Headers @{ 'X-Test' = 'value' } -IncludeContent)
            $result.Count | Should -Be 2
            $result[1].Content | Should -Be 'page'
            Assert-MockCalled Invoke-WebRequest -Times 2 -Exactly -Scope It -ParameterFilter { $Headers['X-Test'] -eq 'value' }
        }
    }
}
