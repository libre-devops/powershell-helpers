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

    It 'does not retry a sign-in Entra will not give a token to: <Code>' -ForEach @(@{ Code = 'AADSTS65001' }, @{ Code = 'AADSTS65002' }) {
        $script:calls = 0
        $text = "$($Code): refused"
        { Invoke-LdoWithRetry -OperationName 'no permission' -MaxRetries 4 -InitialDelaySeconds 0 -MaxDelaySeconds 0 -ScriptBlock {
                $script:calls++
                throw $text
            } } | Should -Throw "*$Code*"
        $script:calls | Should -Be 1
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
            Mock Get-AzContext { }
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
            Mock Get-AzContext { }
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
            Mock Get-AzContext { }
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

    # As Azure PowerShell reports them: its own words outside, and Entra's inside where it keeps them.
    It 'says when the app signed in with has no permission for the API: <Name>' -ForEach @(
        @{
            Name = 'nobody has consented'
            Outer = 'Authentication failed against resource https://api.test. User interaction is required. Please rerun ''Connect-AzAccount'' with additional parameter ''-AuthScope https://api.test''.'
            Inner = 'AADSTS65001: The user or administrator has not consented to use the application with ID ''00000000-0000-0000-0000-000000000001'' named ''Example''. Send an interactive authorization request for this user and resource.'
            Says = 'the app 00000000-0000-0000-0000-000000000001 has no permission for https://api.test in this tenant (AADSTS65001). The sign-in itself is fine*To consent yourself, run Connect-AzAccount -AuthScope https://api.test'
        }
        @{
            Name = 'nobody can consent'
            Outer = 'AADSTS65002: Consent between first party application ''00000000-0000-0000-0000-000000000001'' and first party resource ''00000000-0000-0000-0000-000000000002'' must be configured via preauthorization.'
            Inner = ''
            Says = 'the app 00000000-0000-0000-0000-000000000001 has no permission for https://api.test in this tenant (AADSTS65002). The sign-in itself is fine*sign in with an app of your own that has a permission for that API'
        }
        @{ Name = 'the app is not named'; Outer = 'AADSTS65001: no consent'; Inner = ''; Says = 'the app signed in with has no permission for https://api.test in this tenant (AADSTS65001)*' }
    ) {
        InModuleScope LibreDevOpsHelpers.Graph -Parameters @{ outer = $Outer; inner = $Inner; says = $Says } {
            param($outer, $inner, $says)
            $script:refusal = if ($inner) { [System.Exception]::new($outer, [System.Exception]::new('wrapped', [System.Exception]::new($inner))) } else { [System.Exception]::new($outer) }
            Mock Get-AzContext { }
            Mock Get-AzAccessToken { throw $script:refusal }
            Mock Invoke-RestMethod { }
            Mock Start-Sleep { }
            Clear-LdoGraphTokenCache
            $caught = $null
            try { Get-LdoGraphToken -Resource 'https://api.test' } catch { $caught = $_ }
            $caught.Exception.Message | Should -BeLike $says
            [object]::ReferenceEquals($caught.Exception.InnerException, $script:refusal) | Should -BeTrue
            # A request says the same, having asked once.
            { Invoke-LdoGraphRequest -Uri 'https://api.test/x' -Resource 'https://api.test' } | Should -Throw '*has no permission for https://api.test*'
            Should -Invoke Get-AzAccessToken -Times 2 -Exactly
            Should -Not -Invoke Invoke-RestMethod
        }
    }

    It 'leaves any other refusal as Azure PowerShell worded it' {
        InModuleScope LibreDevOpsHelpers.Graph {
            Mock Get-AzContext { }
            Mock Get-AzAccessToken { throw 'Your Azure credentials have expired, please run Connect-AzAccount' }
            Clear-LdoGraphTokenCache
            { Get-LdoGraphToken -Resource 'https://api.test' } | Should -Throw 'Your Azure credentials have expired, please run Connect-AzAccount'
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

Describe 'Invoke-LdoGraphRequest' {

    It 'keeps the web cmdlet''s debug output, which holds the token, off' {
        InModuleScope LibreDevOpsHelpers.Graph {
            Mock Get-LdoGraphToken { 'secret-tok' }
            Mock Invoke-RestMethod { }
            Invoke-LdoGraphRequest -Uri 'https://api.test/x' -Debug
            Should -Invoke Invoke-RestMethod -Times 1 -Exactly -ParameterFilter { $PesterBoundParameters.ContainsKey('Debug') -and -not $PesterBoundParameters['Debug'] }
        }
    }
}
