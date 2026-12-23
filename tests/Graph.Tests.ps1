BeforeAll {
    $manifest = Join-Path $PSScriptRoot '..' 'LibreDevOpsHelpers' 'LibreDevOpsHelpers.psd1'
    Import-Module $manifest -Force

    # Az.Accounts is not installed in CI, so provide stubs for Get-AzAccessToken and
    # Get-AzContext that the token tests can Mock. Only defined when the real ones are absent.
    if (-not (Get-Command Get-AzAccessToken -ErrorAction SilentlyContinue)) {
        function global:Get-AzAccessToken { param($ResourceUrl) }
    }
    if (-not (Get-Command Get-AzContext -ErrorAction SilentlyContinue)) {
        function global:Get-AzContext { [CmdletBinding()] param() }
    }

    # Builds an error record that looks like a failed Invoke-RestMethod call with the
    # given HTTP status, so retry behaviour can be tested without real network calls.
    function New-HttpError {
        param([int]$Status)
        $response = [pscustomobject]@{ StatusCode = $Status }
        $ex = [System.Exception]::new("http $Status")
        $ex | Add-Member -NotePropertyName Response -NotePropertyValue $response
        return [System.Management.Automation.ErrorRecord]::new($ex, 'http', 'NotSpecified', $null)
    }
}

Describe 'Invoke-LdoWithRetry' {

    It 'returns the script block result on success' {
        Invoke-LdoWithRetry -ScriptBlock { 42 } -OperationName 'ok' | Should -Be 42
    }

    It 'does not retry a non-retryable status (403)' {
        $script:calls = 0
        { Invoke-LdoWithRetry -OperationName 'forbidden' -MaxRetries 4 -ScriptBlock {
                $script:calls++
                throw (New-HttpError -Status 403)
            } } | Should -Throw
        $script:calls | Should -Be 1
    }

    It 'retries a transient status (503) and then succeeds' {
        $script:n = 0
        $result = Invoke-LdoWithRetry -OperationName 'busy' -MaxRetries 5 -InitialDelaySeconds 0 -MaxDelaySeconds 0 -ScriptBlock {
            $script:n++
            if ($script:n -lt 3) { throw (New-HttpError -Status 503) }
            'done'
        }
        $result | Should -Be 'done'
        $script:n | Should -Be 3
    }

    It 'invokes the OnRetry callback before retrying' {
        $script:retries = 0
        $script:attempts = 0
        Invoke-LdoWithRetry -OperationName 'cb' -MaxRetries 3 -InitialDelaySeconds 0 -MaxDelaySeconds 0 `
            -OnRetry { $script:retries++ } -ScriptBlock {
            $script:attempts++
            if ($script:attempts -lt 2) { throw (New-HttpError -Status 500) }
            'ok'
        } | Should -Be 'ok'
        $script:retries | Should -Be 1
    }

    It 'does not retry a missing or an expired sign-in' -ForEach @(
        @{ Message = 'Run Connect-AzAccount to login.' }
        @{ Message = 'Your Azure credentials have not been set up or have expired, please run Connect-AzAccount to set up your Azure credentials.' }
    ) {
        $script:calls = 0
        $text = $Message
        { Invoke-LdoWithRetry -OperationName 'signed out' -MaxRetries 4 -InitialDelaySeconds 0 -MaxDelaySeconds 0 -ScriptBlock {
                $script:calls++
                throw $text
            } } | Should -Throw '*Connect-AzAccount*'
        $script:calls | Should -Be 1
    }

    It 'still retries an error with no HTTP response' {
        $script:calls = 0
        { Invoke-LdoWithRetry -OperationName 'no network' -MaxRetries 3 -InitialDelaySeconds 0 -MaxDelaySeconds 0 -ScriptBlock {
                $script:calls++
                throw 'No such host is known.'
            } } | Should -Throw
        $script:calls | Should -Be 3
    }

    It 'gives up after MaxRetries on persistent transient errors' {
        $script:tries = 0
        { Invoke-LdoWithRetry -OperationName 'always503' -MaxRetries 3 -InitialDelaySeconds 0 -MaxDelaySeconds 0 -ScriptBlock {
                $script:tries++
                throw (New-HttpError -Status 503)
            } } | Should -Throw
        $script:tries | Should -Be 3
    }
}

Describe 'Get-LdoGraphErrorDetail' {

    It 'parses a Graph error body into code and message' {
        $body = '{"error":{"code":"Authorization_RequestDenied","message":"Insufficient privileges"}}'
        $ex = [System.Exception]::new('generic')
        $ex | Add-Member -NotePropertyName Response -NotePropertyValue ([pscustomobject]@{ StatusCode = 403 })
        $record = [System.Management.Automation.ErrorRecord]::new($ex, 'id', 'NotSpecified', $null)
        $record.ErrorDetails = [System.Management.Automation.ErrorDetails]::new($body)

        $detail = Get-LdoGraphErrorDetail -ErrorRecord $record
        $detail | Should -Match 'HTTP 403'
        $detail | Should -Match 'Authorization_RequestDenied'
        $detail | Should -Match 'Insufficient privileges'
    }

    It 'reports no HTTP response for a transport error' {
        $record = [System.Management.Automation.ErrorRecord]::new(
            [System.Exception]::new('dns fail'), 'id', 'NotSpecified', $null)
        Get-LdoGraphErrorDetail -ErrorRecord $record | Should -Match 'No HTTP response'
    }
}

Describe 'Invoke-LdoGraphRequest' {

    It 'sends <Name>' -ForEach @(
        @{ Name = 'text as it is'; Body = 'a,b'; Type = 'text/csv'; Sent = 'a,b' }
        @{ Name = 'an object as JSON'; Body = @{ a = 1 }; Type = 'application/json'; Sent = "{`n  `"a`": 1`n}" }
        @{ Name = 'bytes as they are'; Body = [byte[]]@(80, 75, 3, 4, 0, 255); Type = 'application/zip'; Sent = [byte[]]@(80, 75, 3, 4, 0, 255) }
        @{ Name = 'one byte as it is'; Body = [byte[]]@(80); Type = 'application/zip'; Sent = [byte[]]@(80) }
    ) {
        InModuleScope LibreDevOpsHelpers.Graph -Parameters @{ Body = $Body; Type = $Type; Sent = $Sent } {
            Mock Get-LdoGraphToken { 'tok' }
            $script:asked = $null
            Mock Invoke-RestMethod { $script:asked = @{ Body = $Body; ContentType = $ContentType } }
            Invoke-LdoGraphRequest -Method Post -Uri 'https://graph.microsoft.com/v1.0/things' -Body $Body -ContentType $Type
            , $script:asked.Body | Should -BeOfType $Sent.GetType()
            ($script:asked.Body -join ' ') -replace "`r" | Should -BeExactly ($Sent -join ' ')
            $script:asked.ContentType | Should -BeExactly $Type
        }
    }
}

Describe 'Get-LdoGraphToken and Clear-LdoGraphTokenCache' {

    It 'caches the token and only calls Get-AzAccessToken once' {
        InModuleScope LibreDevOpsHelpers.Graph {
            Mock Get-AzAccessToken {
                [pscustomobject]@{ Token = 'tok-123'; ExpiresOn = [datetimeoffset]::UtcNow.AddHours(1) }
            }
            Clear-LdoGraphTokenCache
            Get-LdoGraphToken -Resource 'https://example.test' | Should -Be 'tok-123'
            Get-LdoGraphToken -Resource 'https://example.test' | Should -Be 'tok-123'
            Should -Invoke Get-AzAccessToken -Times 1 -Exactly
        }
    }

    It 'converts a SecureString token to plaintext' {
        InModuleScope LibreDevOpsHelpers.Graph {
            Mock Get-AzAccessToken {
                $secure = ConvertTo-SecureString 'secret-tok' -AsPlainText -Force
                [pscustomobject]@{ Token = $secure; ExpiresOn = [datetimeoffset]::UtcNow.AddHours(1) }
            }
            Clear-LdoGraphTokenCache
            Get-LdoGraphToken -Resource 'https://secure.test' | Should -Be 'secret-tok'
        }
    }

    It 're-acquires after the cache is cleared' {
        InModuleScope LibreDevOpsHelpers.Graph {
            Mock Get-AzAccessToken {
                [pscustomobject]@{ Token = 'tok'; ExpiresOn = [datetimeoffset]::UtcNow.AddHours(1) }
            }
            Clear-LdoGraphTokenCache
            Get-LdoGraphToken -Resource 'https://x.test' | Out-Null
            Clear-LdoGraphTokenCache
            Get-LdoGraphToken -Resource 'https://x.test' | Out-Null
            Should -Invoke Get-AzAccessToken -Times 2 -Exactly
        }
    }

    It 'does not reuse a token across an Az context switch' {
        InModuleScope LibreDevOpsHelpers.Graph {
            # Same resource, different tenant: the cache must not hand back the first tenant's token.
            $script:ctxTenant = 'tenant-a'
            Mock Get-AzContext {
                [pscustomobject]@{
                    Tenant  = [pscustomobject]@{ Id = $script:ctxTenant }
                    Account = [pscustomobject]@{ Id = 'acct' }
                }
            }
            Mock Get-AzAccessToken {
                [pscustomobject]@{ Token = "tok-$script:ctxTenant"; ExpiresOn = [datetimeoffset]::UtcNow.AddHours(1) }
            }
            Clear-LdoGraphTokenCache
            Get-LdoGraphToken -Resource 'https://ctx.test' | Should -Be 'tok-tenant-a'
            $script:ctxTenant = 'tenant-b'
            Get-LdoGraphToken -Resource 'https://ctx.test' | Should -Be 'tok-tenant-b'
            Should -Invoke Get-AzAccessToken -Times 2 -Exactly
        }
    }
}
