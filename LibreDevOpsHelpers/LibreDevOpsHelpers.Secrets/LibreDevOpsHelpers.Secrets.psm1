Set-StrictMode -Version Latest

# Passwords and tokens in the operating system's own store of them: Windows Credential
# Manager, the macOS login keychain, or the Linux keyring. The twin of the ldo CLI's
# 'ldo secret': each is kept under the same name, written the same way, so a secret saved by
# one is there for the other.
#
# A secret comes back exactly as it was given or not at all. Saving one reads it back, and is
# an error when it differs; one that a store would cut short is refused before it is sent. It
# never goes on a command line, where other accounts could see it, and no log or error
# repeats it. The classes below handle it rather than functions, since PowerShell's module
# logging, which many organisations switch on, writes what a function is given to the event
# log. Text is compared byte for byte: -ceq passes over characters that do not show.

class LdoSecretError : System.Exception {
    # A secret that is not there or cannot be kept, or a store out of reach. Reason says what
    # is wrong and Hint what to do; the message holds both, as ldo prints them.
    [string]$Reason
    [string]$Hint

    LdoSecretError([string]$reason) : base($reason) {
        $this.Reason = $reason
        $this.Hint = ''
    }

    LdoSecretError([string]$reason, [string]$hint) : base($(if ($hint) { "$reason ($hint)" } else { $reason })) {
        $this.Reason = $reason
        $this.Hint = $hint
    }
}

# The service every secret is kept under: the name of the ldo CLI's config folder.
$script:SecretService = 'ldo'
# How long a command is waited for. It may be asking somebody to unlock the keychain.
$script:SecretTimeout = [timespan]::FromMinutes(2)

# ---------------------------------------------------------------------------------------------
# What every store has in common
# ---------------------------------------------------------------------------------------------

class LdoSecretStore {
    # An operating system's store of secrets, each under a name.
    [string]$Service
    [string]$Title      # what a sentence calls it
    [string]$Hint       # what to do where it cannot be reached
    [int]$Limit         # the most bytes one secret can be
    [int]$Tries = 1     # how often a change is made, until it is there to see
    [System.Text.Encoding]$Encoding = [System.Text.UTF8Encoding]::new($false, $true)

    # Each system's own: the bytes kept as a name or null, keeping them, and removing one
    # entry, which is true when there was one.
    [byte[]] ReadBytes([string]$name) { throw [System.NotImplementedException]::new() }
    [void] WriteBytes([string]$name, [byte[]]$data) { throw [System.NotImplementedException]::new() }
    [bool] RemoveOne([string]$name) { throw [System.NotImplementedException]::new() }

    # Held while an entry is changed and checked, until it is disposed of: nothing, for a store
    # that takes changes from several commands at once.
    [System.IDisposable] Turn() { return $null }

    # The bytes kept as a name, or null, once a change to it can be seen.
    [byte[]] ReadBack([string]$name) { return $this.ReadBytes($name) }

    static [bool] IsName([string]$name) {
        # Safe wherever it goes: a credential's name, a command's argument, a line security reads.
        return $name -cmatch '\A[a-z0-9][a-z0-9_-]{0,63}\z'
    }

    static [string] CheckedName([string]$name) {
        if (-not [LdoSecretStore]::IsName($name)) {
            throw [LdoSecretError]::new("a secret's name is lowercase letters, digits, '-' and '_', and at most 64 of them")
        }
        return $name
    }

    # All that a secure string holds. NetworkCredential and ConvertFrom-SecureString stop at a
    # null character, which would save the start of a secret as the whole of it.
    static [string] Text([securestring]$secret) {
        $copy = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
        try { return [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($copy) }
        finally { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($copy) }
    }

    # The secret saved as a name, or empty when there is none: one that is empty is never saved.
    [string] Load([string]$name) {
        $kept = $this.ReadBytes([LdoSecretStore]::CheckedName($name))
        if ($null -eq $kept) { return '' }
        try { return $this.Encoding.GetString($kept) }
        catch { throw [LdoSecretError]::new("what $($this.Title) keeps as '$name' is not text") }
    }

    # Save a secret under a name, replacing what was there, and check that it is there.
    [void] Save([string]$name, [string]$secret) {
        $null = [LdoSecretStore]::CheckedName($name)
        $data = $this.Bytes($secret)
        $turn = $this.Turn()
        try {
            foreach ($try in 1..$this.Tries) {
                $this.WriteBytes($name, $data)
                $kept = $this.ReadBack($name)
                if ($null -ne $kept -and [System.Linq.Enumerable]::SequenceEqual($kept, $data)) { return }
            }
        }
        finally { if ($null -ne $turn) { $turn.Dispose() } }
        throw [LdoSecretError]::new("$($this.Title) did not keep the secret as it was given",
            "another entry may have the same name: Remove-LdoSecret $name, then save it again")
    }

    # Remove a secret. True when there was one, and now there is not.
    [bool] Delete([string]$name) {
        $null = [LdoSecretStore]::CheckedName($name)
        $turn = $this.Turn()
        try {
            foreach ($try in 1..$this.Tries) {
                if (-not $this.RemoveOne($name)) { return $try -gt 1 }
                if ($null -eq $this.ReadBack($name)) { return $true }
            }
        }
        finally { if ($null -ne $turn) { $turn.Dispose() } }
        throw [LdoSecretError]::new("$($this.Title) still has a secret called '$name'",
            'there may be more than one: run the same again to remove the next')
    }

    # A secret as this store keeps it. One that it would not give back is an error.
    [byte[]] Bytes([string]$secret) {
        if ($secret.Length -eq 0) { throw [LdoSecretError]::new('the secret is empty') }
        if ($secret.Contains([char]0)) { throw [LdoSecretError]::new('the secret has a null character in it, which would end it there') }
        $data = $null
        try { $data = $this.Encoding.GetBytes($secret) }
        catch { throw [LdoSecretError]::new('the secret is not text') }
        if ($data.Length -gt $this.Limit) {
            throw [LdoSecretError]::new("the secret is too long for $($this.Title)", "it can be $($this.Limit) bytes, and this is $($data.Length)")
        }
        return $data
    }

    [LdoSecretError] Refused([string]$action, [string]$why) {
        return [LdoSecretError]::new("cannot $action $($this.Title): $why", $this.Hint)
    }
}

# ---------------------------------------------------------------------------------------------
# Windows
# ---------------------------------------------------------------------------------------------

# Read, write and delete a generic credential, which belongs to the signed-in account and is
# the only kind that Windows gives back to a program.
$script:CredentialManagerSource = @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Runtime.InteropServices.ComTypes;
using System.Threading;

namespace LibreDevOpsHelpers
{
    public sealed class CredentialManager
    {
        private const uint Generic = 1;
        private const uint LocalMachine = 2; // for this account on this machine, and never roamed to another
        private const int NotFound = 1168;

        public int TurnWait = 10000; // milliseconds: a turn takes a few

        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct Credential
        {
            public uint Flags;
            public uint Type;
            public string TargetName;
            public string Comment;
            public FILETIME LastWritten;
            public uint BlobSize;
            public IntPtr Blob;
            public uint Persist;
            public uint AttributeCount;
            public IntPtr Attributes;
            public string TargetAlias;
            public string UserName;
        }

        [DllImport("advapi32.dll", EntryPoint = "CredReadW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredRead(string target, uint type, uint flags, out IntPtr credential);

        [DllImport("advapi32.dll", EntryPoint = "CredWriteW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredWrite(ref Credential credential, uint flags);

        [DllImport("advapi32.dll", EntryPoint = "CredDeleteW", CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool CredDelete(string target, uint type, uint flags);

        [DllImport("advapi32.dll")]
        private static extern void CredFree(IntPtr credential);

        // The bytes kept under target, or null when there is no such credential.
        public byte[] Read(string target)
        {
            IntPtr found;
            if (!CredRead(target, Generic, 0, out found))
            {
                int error = Marshal.GetLastWin32Error();
                if (error == NotFound) { return null; }
                throw new Win32Exception(error);
            }
            try
            {
                Credential credential = Marshal.PtrToStructure<Credential>(found);
                byte[] blob = new byte[credential.BlobSize];
                if (blob.Length > 0) { Marshal.Copy(credential.Blob, blob, 0, blob.Length); }
                Clear(credential.Blob, blob.Length); // what is freed is not cleared
                return blob;
            }
            finally { CredFree(found); }
        }

        // Keep blob under target, replacing what was there.
        public void Write(string target, string user, byte[] blob)
        {
            IntPtr source = Marshal.AllocHGlobal(blob.Length);
            try
            {
                Marshal.Copy(blob, 0, source, blob.Length);
                Credential credential = new Credential
                {
                    Type = Generic, TargetName = target, UserName = user, Persist = LocalMachine,
                    BlobSize = (uint)blob.Length, Blob = source,
                };
                if (!CredWrite(ref credential, 0)) { throw new Win32Exception(Marshal.GetLastWin32Error()); }
            }
            finally
            {
                Clear(source, blob.Length);
                Marshal.FreeHGlobal(source);
            }
        }

        // Remove target. True when there was one.
        public bool Delete(string target)
        {
            if (CredDelete(target, Generic, 0)) { return true; }
            int error = Marshal.GetLastWin32Error();
            if (error == NotFound) { return false; }
            throw new Win32Exception(error);
        }

        // Wait until a read shows what Windows keeps. While another program changes a credential,
        // reads come from memory, which can differ from what is on the disk. On the slowest machine
        // it was measured on, that was over in 50 ms.
        public void Settle() { Thread.Sleep(250); }

        // Wait for whoever holds the lock called name, and hold it until this is disposed of. It
        // guards against a rare fault, so one that cannot be had, as when a program that has it
        // hangs, is done without.
        public IDisposable Turn(string name) { return new HeldTurn(name, TurnWait); }

        private sealed class HeldTurn : IDisposable
        {
            private readonly Mutex turn;
            private readonly bool ours;

            public HeldTurn(string name, int wait)
            {
                try { turn = new Mutex(false, name); }
                catch (Exception error) when (error is IOException || error is UnauthorizedAccessException || error is WaitHandleCannotBeOpenedException) { return; }
                try { ours = turn.WaitOne(wait); }
                catch (AbandonedMutexException) { ours = true; } // whoever had it was killed
            }

            public void Dispose()
            {
                if (ours) { turn.ReleaseMutex(); }
                if (turn != null) { turn.Dispose(); }
            }
        }

        private static void Clear(IntPtr memory, int length)
        {
            for (int at = 0; at < length; at++) { Marshal.WriteByte(memory, at, 0); }
        }
    }
}
'@

class LdoWindowsSecretStore : LdoSecretStore {
    # Generic credentials called <service>:<name>. The secret is UTF-16, as Windows' own tools
    # write it, so one added by hand in Credential Manager, or with cmdkey, is read as well.
    #
    # Windows mixes up credentials that several programs change at the same moment, whichever
    # credentials they are: one that was saved can be gone, and one that was removed back, and a
    # program that looks at once is told that all is well. Of those that six programs saved at
    # once, 3 in 100 were lost, and of those they removed, 14 in 100 (Windows 11 build 26300, and
    # Windows Server 2022 and 2025 do it too). So the tools that share these entries take turns to
    # change them, and as no other program does, each change is looked at once Windows has settled,
    # and made again when it is not there.
    [object]$Api

    LdoWindowsSecretStore([string]$service, [object]$api) {
        $this.Service = $service
        $this.Api = $api
        $this.Title = 'Windows Credential Manager'
        $this.Hint = 'it needs a normal sign-in to Windows, which a service or an SSH session may not have'
        $this.Limit = 2560  # CRED_MAX_CREDENTIAL_BLOB_SIZE
        $this.Tries = 5
        $this.Encoding = [System.Text.UnicodeEncoding]::new($false, $false, $true)
    }

    [byte[]] ReadBytes([string]$name) { return $this.ReadTarget("$($this.Service):$name") }

    [System.IDisposable] Turn() { return $this.Api.Turn("Local\$($this.Service)-keychain") }

    [byte[]] ReadBack([string]$name) {
        $this.Api.Settle()
        return $this.ReadBytes($name)
    }

    [void] WriteBytes([string]$name, [byte[]]$data) {
        try { $this.Api.Write("$($this.Service):$name", $name, $data) }
        catch { throw $this.Refused('write to', $_.Exception.GetBaseException().Message) }
    }

    [bool] RemoveOne([string]$name) {
        try { return $this.Api.Delete("$($this.Service):$name") }
        catch { throw $this.Refused('write to', $_.Exception.GetBaseException().Message) }
    }

    [byte[]] ReadTarget([string]$target) {
        try { return $this.Api.Read($target) }
        catch { throw $this.Refused('read', $_.Exception.GetBaseException().Message) }
    }

    # The text of a credential that any program saved, or empty when there is none. Windows' own
    # tools write UTF-16, and some programs UTF-8, and nothing says which. In UTF-16 the second
    # byte of each letter is a small one: 0 in English, 4 in Russian. In UTF-8 it is not.
    [string] LoadTarget([string]$target) {
        $kept = $this.ReadTarget($target)
        if ($null -eq $kept -or $kept.Length -eq 0) { return '' }
        $wide = $kept.Length % 2 -eq 0
        for ($at = 1; $wide -and $at -lt $kept.Length; $at += 2) { $wide = $kept[$at] -lt 32 }
        $narrow = [System.Text.UTF8Encoding]::new($false, $true)
        foreach ($each in $(if ($wide) { $this.Encoding, $narrow } else { $narrow, $this.Encoding })) {
            try { $text = $each.GetString($kept) }
            catch { continue }
            if ($text.EndsWith([char]0)) { $text = $text.Substring(0, $text.Length - 1) }  # how some programs end it
            if (-not $text.Contains([char]0)) { return $text }
        }
        throw [LdoSecretError]::new("what $($this.Title) keeps as '$target' is not text")
    }
}

# ---------------------------------------------------------------------------------------------
# macOS and Linux, each through a command
# ---------------------------------------------------------------------------------------------

class LdoSecretCommand {
    # A command that is given a secret, or gives one. What it reads and writes is bytes, as
    # they are, and only standard input and output carry them.
    [string]$Path
    [timespan]$Timeout

    LdoSecretCommand([string]$path, [timespan]$timeout) {
        $this.Path = $path
        $this.Timeout = $timeout
    }

    # Run it, giving it the bytes to read: its exit code (Code), and what it wrote to its
    # standard output (Out, in bytes) and to its standard error (Said, in text).
    [hashtable] Run([string[]]$arguments, [byte[]]$given) {
        $start = [System.Diagnostics.ProcessStartInfo]::new($this.Path)
        foreach ($argument in $arguments) { $start.ArgumentList.Add($argument) }
        $start.UseShellExecute = $false
        $start.RedirectStandardInput = $true
        $start.RedirectStandardOutput = $true
        $start.RedirectStandardError = $true
        $process = [System.Diagnostics.Process]::Start($start)
        try {
            $written = [System.IO.MemoryStream]::new()
            $complaint = [System.IO.MemoryStream]::new()
            $reading = @($process.StandardOutput.BaseStream.CopyToAsync($written), $process.StandardError.BaseStream.CopyToAsync($complaint))
            try {
                if ($null -ne $given) { $process.StandardInput.BaseStream.Write($given, 0, $given.Length) }
                $process.StandardInput.Close()
            }
            catch [System.IO.IOException] { $null = $_ }  # it ended without reading it all, and its exit code says why
            $this.Wait($process, $reading)
            return @{ Code = $process.ExitCode; Out = $written.ToArray(); Said = [System.Text.Encoding]::UTF8.GetString($complaint.ToArray()) }
        }
        finally {
            if (-not $process.HasExited) { $process.Kill($true) }
            $process.Dispose()
        }
    }

    # Wait for it to end, and for all it wrote. In short waits, so that Ctrl+C stops it.
    hidden [void] Wait([System.Diagnostics.Process]$process, [System.Threading.Tasks.Task[]]$reading) {
        $clock = [System.Diagnostics.Stopwatch]::StartNew()
        while (-not ($process.WaitForExit(100) -and [System.Threading.Tasks.Task]::WaitAll($reading, 100))) {
            if ($clock.Elapsed -gt $this.Timeout) { throw [System.TimeoutException]::new("it did not end within $($this.Timeout.TotalSeconds) seconds") }
        }
    }
}

class LdoCommandSecretStore : LdoSecretStore {
    # One reached through a command, which is given a secret on standard input only.
    [object]$Command

    [hashtable] Ask([string]$action, [string[]]$arguments, [byte[]]$given) {
        try { return $this.Command.Run($arguments, $given) }
        catch { throw $this.Refused($action, $_.Exception.GetBaseException().Message) }
    }

    # What a command said, on one line, or its exit code when it said nothing.
    static [string] Line([string]$said, [int]$code) {
        $line = ($said -replace '\s+', ' ').Trim()
        if ($line.Length -gt 0) { return $line }
        return "exit code $code"
    }
}

class LdoMacSecretStore : LdoCommandSecretStore {
    # The login keychain, through security, which macOS comes with.

    LdoMacSecretStore([string]$service, [object]$command) {
        $this.Service = $service
        $this.Command = $command
        $this.Title = 'the macOS keychain'
        $this.Hint = "over SSH the login keychain is locked: 'security unlock-keychain' unlocks it"
        # security takes 4,095 characters of a line as one command, and the rest as another.
        # The secret is two for each byte, which leaves room for the rest of the command.
        $this.Limit = 1900
    }

    [byte[]] ReadBytes([string]$name) {
        $done = $this.Ask('read', @('find-generic-password', '-s', $this.Service, '-a', $name, '-w'), $null)
        if ($done.Code -eq 44) { return $null }  # there is no such entry
        if ($done.Code -ne 0) { throw $this.Refused('read', $this.Why($done.Code, $done.Said)) }
        $shown = [System.Text.Encoding]::Latin1.GetString($done.Out) -replace '\n\z'  # a character for each byte
        if ($this.IsHex($name, $shown)) { return [Convert]::FromHexString($shown) }
        return [System.Text.Encoding]::Latin1.GetBytes($shown)
    }

    # Whether what is shown is a secret's bytes in hexadecimal, which is how security writes
    # one with anything but plain ASCII in it, and does not say so. A secret can also look like
    # that and be plain. Asked for the entry's details, it marks which.
    [bool] IsHex([string]$name, [string]$shown) {
        if ($shown -cnotmatch '\A(?:[0-9a-f]{2})+\z') { return $false }
        $done = $this.Ask('read', @('find-generic-password', '-s', $this.Service, '-a', $name, '-g'), $null)
        if ($done.Code -ne 0) { throw $this.Refused('read', $this.Why($done.Code, '')) }  # its error has the secret in it
        return $done.Said -cmatch '(?m)^password: 0x'
    }

    [void] WriteBytes([string]$name, [byte[]]$data) {
        # In interactive mode the command itself, and so the secret, is read from standard
        # input. Hexadecimal needs no quotes, whatever is in it.
        $line = "add-generic-password -U -s $($this.Service) -a $name -X $([Convert]::ToHexString($data).ToLowerInvariant())`n"
        $done = $this.Ask('write to', @('-i'), [System.Text.Encoding]::ASCII.GetBytes($line))
        if ($done.Code -ne 0) { throw $this.Refused('write to', $this.Why($done.Code, $done.Said)) }
    }

    [bool] RemoveOne([string]$name) {
        $done = $this.Ask('write to', @('delete-generic-password', '-s', $this.Service, '-a', $name), $null)
        if ($done.Code -ne 0 -and $done.Code -ne 44) { throw $this.Refused('write to', $this.Why($done.Code, $done.Said)) }
        return $done.Code -eq 0
    }

    # What security ends with is the last byte of the keychain's own error, which it gives
    # without a word when it reads.
    [string] Why([int]$code, [string]$said) {
        switch ($code) {
            36 { return 'it is locked, and nobody can be asked to unlock it here' }
            51 { return 'it was not unlocked' }
            128 { return 'you did not allow it' }
        }
        return [LdoCommandSecretStore]::Line($said, $code)
    }
}

class LdoLinuxSecretStore : LdoCommandSecretStore {
    # The Secret Service of a Linux desktop, through secret-tool. The attributes are those the
    # keyring packages of Python and Go use.

    LdoLinuxSecretStore([string]$service, [object]$command) {
        $this.Service = $service
        $this.Command = $command
        $this.Title = 'the system keyring'
        $this.Hint = 'it needs secret-tool (libsecret-tools on Debian and Ubuntu, libsecret on Fedora and RHEL) and a keyring that is running and unlocked, such as GNOME Keyring'
        $this.Limit = 8191  # secret-tool reads 8,192 bytes, and keeps what it read of a longer one
    }

    [byte[]] ReadBytes([string]$name) {
        $done = $this.Ask('read', @('lookup', 'service', $this.Service, 'username', $name), $null)
        if ($done.Code -eq 0) { return $done.Out }
        if ($done.Said.Trim().Length -gt 0) { throw $this.Refused('read', $this.Why($done)) }
        return $null  # it had nothing to say: there is no such secret
    }

    [void] WriteBytes([string]$name, [byte[]]$data) {
        $done = $this.Ask('write to', @('store', "--label=$($this.Service): $name", 'service', $this.Service, 'username', $name), $data)
        if ($done.Code -ne 0) { throw $this.Refused('write to', $this.Why($done)) }
    }

    [bool] RemoveOne([string]$name) {
        if ($null -eq $this.ReadBytes($name)) { return $false }
        $done = $this.Ask('write to', @('clear', 'service', $this.Service, 'username', $name), $null)
        if ($done.Code -ne 0) { throw $this.Refused('write to', $this.Why($done)) }
        return $true
    }

    # Its own message, without what the libraries under it may write around that.
    [string] Why([hashtable]$done) {
        $own = @($done.Said -split '\r?\n' | Where-Object { $_ -clike 'secret-tool: *' } | ForEach-Object { $_.Substring(13) })
        return [LdoCommandSecretStore]::Line($(if ($own.Count -gt 0) { $own -join ' ' } else { $done.Said }), $done.Code)
    }
}

function Get-LdoSecretStore {
    # Internal: this operating system's store.
    [OutputType([LdoSecretStore])]
    param()

    switch (Get-LdoOperatingSystem) {
        'Windows' {
            if (-not ('LibreDevOpsHelpers.CredentialManager' -as [type])) { Add-Type -TypeDefinition $script:CredentialManagerSource }
            return [LdoWindowsSecretStore]::new($script:SecretService, (New-Object -TypeName 'LibreDevOpsHelpers.CredentialManager'))
        }
        'macOS' {
            return [LdoMacSecretStore]::new($script:SecretService, [LdoSecretCommand]::new('/usr/bin/security', $script:SecretTimeout))
        }
    }
    $store = [LdoLinuxSecretStore]::new($script:SecretService, $null)
    # By its whole path: .NET looks for a bare name in the current folder before PATH.
    $tool = Get-Command -Name 'secret-tool' -CommandType Application -TotalCount 1 -ErrorAction Ignore
    if ($null -eq $tool) { throw $store.Refused('use', "'secret-tool' is not on PATH") }
    $store.Command = [LdoSecretCommand]::new($tool.Source, $script:SecretTimeout)
    return $store
}

function Read-LdoSecret {
    # Internal: ask for a secret without showing it.
    [OutputType([securestring])]
    param([Parameter(Mandatory)][string]$Prompt)

    # Without a terminal, Read-Host ends the script it is in there and then, with exit code 0
    # and not a word, or waits for ever.
    if ($Host.Name -ceq 'ConsoleHost' -and [Console]::IsInputRedirected) {
        throw [LdoSecretError]::new('there is no terminal to ask for the secret on', 'give it with -Secret')
    }
    return Read-Host -Prompt $Prompt -AsSecureString
}

# ---------------------------------------------------------------------------------------------
# The commands
# ---------------------------------------------------------------------------------------------

function Get-LdoSecret {
    <#
    .SYNOPSIS
        Gets a password or token from Windows Credential Manager, the macOS keychain or the Linux keyring.

    .DESCRIPTION
        Returns a secret saved with Set-LdoSecret, or with 'ldo secret set', as a SecureString, or
        as text with -AsPlainText. It is an error when none is saved under that name.

        On Windows, -Target reads any generic credential instead, by the name that Credential
        Manager or 'cmdkey /list' shows for it, such as one that Git or another program saved.

        Only your own account can read these stores, but any program running as you can. They keep
        a secret out of files and shell history. They do not protect it from malware on your
        machine.

    .PARAMETER Name
        The name the secret was saved under: lowercase letters, digits, '-' and '_'.

    .PARAMETER Target
        Windows only: the name of any generic credential in Credential Manager.

    .PARAMETER AsPlainText
        Return the secret as text.

    .EXAMPLE
        Get-LdoServiceNowSecurityIncident -Mine -Credential ([pscredential]::new('ana', (Get-LdoSecret snow-dev)))

    .EXAMPLE
        $env:JIRA_TOKEN = Get-LdoSecret jira -AsPlainText

    .EXAMPLE
        Get-LdoSecret -Target 'git:https://github.com' -AsPlainText

    .OUTPUTS
        System.Security.SecureString, or System.String with -AsPlainText
    #>
    [CmdletBinding(DefaultParameterSetName = 'Name')]
    [OutputType([securestring], [string])]
    param(
        [Parameter(Mandatory, Position = 0, ParameterSetName = 'Name')]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [Parameter(Mandatory, ParameterSetName = 'Target')]
        [ValidateNotNullOrEmpty()]
        [string]$Target,

        [switch]$AsPlainText
    )

    try {
        $byTarget = $PSCmdlet.ParameterSetName -ceq 'Target'
        if ($byTarget -and (Get-LdoOperatingSystem) -cne 'Windows') {
            throw [LdoSecretError]::new('-Target names a credential in Windows Credential Manager, and this is not Windows', 'give -Name')
        }
        if (-not $byTarget) { $null = [LdoSecretStore]::CheckedName($Name) }
        $store = Get-LdoSecretStore
        $secret = if ($byTarget) { $store.LoadTarget($Target) } else { $store.Load($Name) }
        if ($secret.Length -eq 0) {
            if ($byTarget) { throw [LdoSecretError]::new("no generic credential called '$Target' has a password in $($store.Title)", "'cmdkey /list' shows what there is") }
            throw [LdoSecretError]::new("no secret is saved as '$Name' in $($store.Title)", "save it with Set-LdoSecret $Name")
        }
        if ($AsPlainText) { return $secret }
        return [System.Net.NetworkCredential]::new('', $secret).SecurePassword
    }
    catch {
        # Under -ErrorAction SilentlyContinue a bare throw is passed over: this always stops it.
        $PSCmdlet.ThrowTerminatingError($_)
    }
}

function Set-LdoSecret {
    <#
    .SYNOPSIS
        Saves a password or token in Windows Credential Manager, the macOS keychain or the Linux keyring.

    .DESCRIPTION
        Asks for the secret without showing it, unless -Secret gives it, and replaces any saved
        under that name. It is read back to check it, and one too long for the store is refused:
        1,280 characters on Windows, 1,900 bytes on macOS and 8,191 bytes on Linux.

        Windows and macOS need nothing installed. Linux needs secret-tool (libsecret-tools on Debian
        and Ubuntu, libsecret on Fedora and RHEL) and a keyring that is running and unlocked.

        The ldo CLI reads the same secrets: a profile in its config file names one with
        password_keychain, client_secret_keychain or token_keychain.

    .PARAMETER Name
        What to call the secret: lowercase letters, digits, '-' and '_', and at most 64 of them.

    .PARAMETER Secret
        The secret. It is asked for when left out.

    .EXAMPLE
        Set-LdoSecret snow-dev

    .EXAMPLE
        Set-LdoSecret snow-dev -Secret (Get-Credential -UserName ana -Message 'ServiceNow').Password

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([void])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Name,

        [ValidateNotNull()]
        [securestring]$Secret
    )

    try {
        $null = [LdoSecretStore]::CheckedName($Name)
        $store = Get-LdoSecretStore
        if (-not $PSCmdlet.ShouldProcess($store.Title, "Save a secret as '$Name'")) { return }
        $typed = -not $PSBoundParameters.ContainsKey('Secret')
        if ($typed) { $Secret = Read-LdoSecret -Prompt "Secret to save as $Name" }
        $value = [LdoSecretStore]::Text($Secret)
        # Ctrl+V does not paste in every terminal. Nothing shows at a hidden prompt, so what it
        # typed instead would be saved, and refused somewhere else later.
        if ($typed -and $value -match '[\x00-\x1f\x7f]') {
            throw [LdoSecretError]::new('that has a control character in it, which is what Ctrl+V types in some terminals', 'paste with a right click or Shift+Insert')
        }
        if ($value.Length -gt 0 -and ([char]::IsWhiteSpace($value[0]) -or [char]::IsWhiteSpace($value[-1]))) {
            Write-LdoLog -Level WARN -Message 'The secret starts or ends with a space, which is kept.'
        }
        $store.Save($Name, $value)
        Write-LdoLog -Level SUCCESS -Message "Saved $Name in $($store.Title). Remove-LdoSecret $Name removes it."
    }
    catch { $PSCmdlet.ThrowTerminatingError($_) }
}

function Test-LdoSecret {
    <#
    .SYNOPSIS
        Says whether a secret is saved, without showing it.

    .DESCRIPTION
        True when Set-LdoSecret or 'ldo secret set' has saved a secret under this name, else false.
        It is an error when the operating system's store cannot be reached.

    .PARAMETER Name
        The name of the secret.

    .EXAMPLE
        if (-not (Test-LdoSecret snow-dev)) { Set-LdoSecret snow-dev }

    .OUTPUTS
        System.Boolean
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    try {
        $null = [LdoSecretStore]::CheckedName($Name)
        return (Get-LdoSecretStore).Load($Name).Length -gt 0
    }
    catch { $PSCmdlet.ThrowTerminatingError($_) }
}

function Remove-LdoSecret {
    <#
    .SYNOPSIS
        Removes a saved secret from this machine.

    .DESCRIPTION
        Removes a secret that Set-LdoSecret or 'ldo secret set' saved. It does not change the
        password itself. Where none is saved under that name, it says so and does nothing.

    .PARAMETER Name
        The name of the secret.

    .EXAMPLE
        Remove-LdoSecret snow-dev

    .OUTPUTS
        None
    #>
    [CmdletBinding(SupportsShouldProcess)]
    [OutputType([void])]
    param(
        [Parameter(Mandatory, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    try {
        $null = [LdoSecretStore]::CheckedName($Name)
        $store = Get-LdoSecretStore
        if (-not $PSCmdlet.ShouldProcess($store.Title, "Remove the secret '$Name'")) { return }
        if ($store.Delete($Name)) { Write-LdoLog -Level SUCCESS -Message "Removed $Name from $($store.Title)." }
        else { Write-LdoLog -Level INFO -Message "No secret was saved as $Name." }
    }
    catch { $PSCmdlet.ThrowTerminatingError($_) }
}

Export-ModuleMember -Function `
    Get-LdoSecret, `
    Set-LdoSecret, `
    Test-LdoSecret, `
    Remove-LdoSecret
