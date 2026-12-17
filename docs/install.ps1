# Install the standalone pyrn release executable or an explicitly selected Python tool environment.
& {
    $ErrorActionPreference = 'Stop'
    $versionPattern = '(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'

    function Install-PyrnCompletions([string]$binaryPath) {
        if ($env:PYRN_NO_COMPLETIONS -eq '1' -or [string]::IsNullOrWhiteSpace($binaryPath)) { return }
        if (-not (Test-Path -LiteralPath $binaryPath -PathType Leaf)) { return }
        $prevExit = $global:LASTEXITCODE
        $prevProfile = $env:PYRN_COMPLETION_PROFILE
        $setProfile = [string]::IsNullOrEmpty($prevProfile) -and -not [string]::IsNullOrWhiteSpace([string]$PROFILE)
        try {
            if ($setProfile) { $env:PYRN_COMPLETION_PROFILE = [string]$PROFILE }
            $compOut = & $binaryPath completion --install 2>$null
            if ($LASTEXITCODE -eq 0 -and $compOut) {
                $compOut | ForEach-Object { Write-Output $_ }
            }
        } catch {
            # Completion setup is best-effort and must never fail installation.
        } finally {
            if ($setProfile) {
                if ($null -eq $prevProfile) { Remove-Item Env:PYRN_COMPLETION_PROFILE -ErrorAction SilentlyContinue }
                else { $env:PYRN_COMPLETION_PROFILE = $prevProfile }
            }
            $global:LASTEXITCODE = $prevExit
        }
    }

    function Install-PythonPyrn {
        $package = 'pyrn'
        if ($version) { $package = "pyrn==$version" }
        $uvCommand = Get-Command uv -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
        if ($uvCommand) {
            $uvExecutable = $uvCommand.Source
        } else {
            if (!$HOME) { throw 'Installing uv requires a user profile; set USERPROFILE or install uv on PATH' }
            $installer = Join-Path ([IO.Path]::GetTempPath()) ([IO.Path]::GetRandomFileName() + '.ps1')
            $previousInstall = $env:UV_UNMANAGED_INSTALL
            try {
                Invoke-WebRequest -UseBasicParsing -Uri 'https://astral.sh/uv/install.ps1' -OutFile $installer -TimeoutSec 120
                $env:UV_UNMANAGED_INSTALL = Join-Path $HOME '.local/bin'
                & ([scriptblock]::Create([IO.File]::ReadAllText($installer)))
                $uvExecutable = Join-Path $env:UV_UNMANAGED_INSTALL 'uv.exe'
                if (-not (Test-Path -LiteralPath $uvExecutable -PathType Leaf)) {
                    throw 'uv installation did not produce an executable'
                }
            } finally {
                $env:UV_UNMANAGED_INSTALL = $previousInstall
                Remove-Item -LiteralPath $installer -Force -ErrorAction SilentlyContinue
            }
        }
        & $uvExecutable --no-config tool install --python 3.12 $package
        if ($LASTEXITCODE -ne 0) { throw "uv tool install failed with exit code $LASTEXITCODE" }
        if ($env:PYRN_NO_COMPLETIONS -ne '1') {
            $compBin = $null
            $prevExit = $global:LASTEXITCODE
            try {
                $toolBinDir = (& $uvExecutable --no-config tool dir --bin 2>$null | Select-Object -First 1)
                if ($toolBinDir) {
                    $candidate = Join-Path $toolBinDir.Trim() 'pyrn.exe'
                    if (Test-Path -LiteralPath $candidate -PathType Leaf) { $compBin = $candidate }
                }
            } catch { } finally {
                $global:LASTEXITCODE = $prevExit
            }
            if (-not $compBin) {
                $pyrnCmd = Get-Command pyrn -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
                if ($pyrnCmd) { $compBin = $pyrnCmd.Source }
            }
            Install-PyrnCompletions $compBin
        }
        if ($env:PYRN_NO_MODIFY_PATH -ne '1') {
            & $uvExecutable --no-config tool update-shell
            if ($LASTEXITCODE -ne 0) { throw "uv tool update-shell failed with exit code $LASTEXITCODE" }
        }
        Write-Output 'pyrn installed. Open a new terminal and run pyrn --help.'
        Write-Output 'Update: uv tool upgrade pyrn. Remove: uv tool uninstall pyrn.'
    }

    function Get-ReleaseFile([string]$url, [string]$path, [int]$limit) {
        $deadline = [Threading.CancellationTokenSource]::new(120000)
        try {
            for ($redirect = 0; $redirect -le 5; $redirect++) {
                $response = $client.GetAsync($url, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token).GetAwaiter().GetResult()
                try {
                    $status = [int]$response.StatusCode
                    if ($status -eq 404) { return $false }
                    if ($status -in 301, 302, 303, 307, 308) {
                        if ($loopback -or !$response.Headers.Location) { throw 'Unexpected release redirect' }
                        $next = [Uri]::new([Uri]$url, $response.Headers.Location)
                        if ($next.Scheme -ne 'https' -or $next.UserInfo) { throw 'Unsafe release redirect' }
                        $url = $next.AbsoluteUri
                        continue
                    }
                    if ($status -ne 200) { throw "Release server returned HTTP $status" }
                    if ($response.Content.Headers.ContentLength -gt $limit) { throw 'Release download exceeds size limit' }
                    $source = $response.Content.ReadAsStreamAsync().GetAwaiter().GetResult()
                    $file = [IO.File]::Open($path, 'CreateNew', 'Write', 'None')
                    try {
                        $buffer = [byte[]]::new(65536)
                        while (($count = $source.ReadAsync($buffer, 0, $buffer.Length, $deadline.Token).GetAwaiter().GetResult()) -gt 0) {
                            if ($file.Length + $count -gt $limit) { throw 'Release download exceeds size limit' }
                            $file.Write($buffer, 0, $count)
                        }
                    } finally { $file.Dispose() }
                    return $true
                } finally { $response.Dispose() }
            }
            throw 'Too many release redirects'
        } finally { $deadline.Dispose() }
    }

    function Resolve-LatestVersion([string]$releaseBase) {
        $deadline = [Threading.CancellationTokenSource]::new(30000)
        $request = [Net.Http.HttpRequestMessage]::new([Net.Http.HttpMethod]::Head, "$releaseBase/latest")
        try {
            $response = $client.SendAsync($request, [Net.Http.HttpCompletionOption]::ResponseHeadersRead, $deadline.Token).GetAwaiter().GetResult()
            try {
                if ([int]$response.StatusCode -in 301, 302, 303, 307, 308 -and $response.Headers.Location) {
                    $resolved = [Uri]::new([Uri]"$releaseBase/latest", $response.Headers.Location)
                    if (($loopback -or $resolved.Scheme -eq 'https') -and !$resolved.UserInfo -and
                        $resolved.AbsoluteUri -cmatch ("\A" + [Regex]::Escape($releaseBase) + "/tag/v($versionPattern)\z")) {
                        return $Matches[1]
                    }
                }
            } finally { $response.Dispose() }
        } finally {
            $request.Dispose()
            $deadline.Dispose()
        }
        return $null
    }

    function Assert-RegularFile([string]$path) {
        $attrs = [IO.File]::GetAttributes($path)
        if ($attrs -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) {
            throw 'Refusing to replace a linked file or directory'
        }
    }

    function Get-Sha256Hex([string]$path) {
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            $stream = [IO.File]::OpenRead($path)
            try {
                return [BitConverter]::ToString($sha.ComputeHash($stream)).Replace('-', '').ToLowerInvariant()
            } finally { $stream.Dispose() }
        } finally { $sha.Dispose() }
    }

    function Test-SemVerLess([string]$left, [string]$right) {
        $lp = $left.Split('.')
        $rp = $right.Split('.')
        for ($idx = 0; $idx -lt 3; $idx++) {
            $lv = [int]$lp[$idx]
            $rv = [int]$rp[$idx]
            if ($lv -lt $rv) { return $true }
            if ($lv -gt $rv) { return $false }
        }
        return $false
    }

    function Normalize-PathEntry([string]$entry) {
        if ([string]::IsNullOrWhiteSpace($entry)) { return '' }
        $expanded = [Environment]::ExpandEnvironmentVariables($entry.Trim().Trim('"'))
        try {
            if ([IO.Path]::IsPathRooted($expanded)) {
                $expanded = [IO.Path]::GetFullPath($expanded)
            }
        } catch { }
        if ($expanded -match '\A[A-Za-z]:[/\\]\z') {
            return ($expanded.Substring(0, 2) + '\').ToLowerInvariant()
        }
        return $expanded.Replace('/', '\').TrimEnd('\').ToLowerInvariant()
    }

    function Send-EnvironmentChangeBroadcast {
        if ($env:PYRN_TEST_BROADCAST_MARKER) {
            [IO.File]::WriteAllText($env:PYRN_TEST_BROADCAST_MARKER, 'WM_SETTINGCHANGE')
        }
        if ($env:PYRN_TEST_USER_ENV_REG_SUBKEY) {
            return
        }
        try {
            if (-not ('Win32.PyrnEnvironmentNotifier' -as [type])) {
                Add-Type -Namespace Win32 -Name PyrnEnvironmentNotifier -MemberDefinition @'
[DllImport("user32.dll", SetLastError = true, CharSet = CharSet.Auto)]
public static extern IntPtr SendMessageTimeout(
    IntPtr windowHandle,
    uint message,
    UIntPtr wordParam,
    string textParam,
    uint flags,
    uint timeoutMs,
    out UIntPtr result);
'@ -ErrorAction SilentlyContinue
            }
            $notifyResult = [UIntPtr]::Zero
            [void][Win32.PyrnEnvironmentNotifier]::SendMessageTimeout(
                [IntPtr]0xffff,
                0x001A,
                [UIntPtr]::Zero,
                'Environment',
                2,
                1500,
                [ref]$notifyResult
            )
        } catch { }
    }

    function Remove-StaleInstallDirs([string]$installDir, [string]$currentTmp) {
        $guidDirPattern = '\A\.pyrn-install\.[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\z'
        foreach ($entry in [IO.Directory]::EnumerateDirectories($installDir, '.pyrn-install.*')) {
            if ([IO.Path]::GetFullPath($entry) -ieq [IO.Path]::GetFullPath($currentTmp)) { continue }
            $name = [IO.Path]::GetFileName($entry)
            if ($name -cnotmatch $guidDirPattern) { continue }
            try {
                $dirAttrs = [IO.File]::GetAttributes($entry)
                if (($dirAttrs -band [IO.FileAttributes]::ReparsePoint) -ne 0) { continue }
                $staleExe = Join-Path $entry 'previous.exe'
                # Only prune directories that contain a locked-upgrade previous.exe so an empty
                # staging directory created by a concurrent installer is never removed.
                if (![IO.File]::Exists($staleExe)) { continue }
                $exeAttrs = [IO.File]::GetAttributes($staleExe)
                if (($exeAttrs -band ([IO.FileAttributes]::ReparsePoint -bor [IO.FileAttributes]::Directory)) -ne 0) { continue }
                [IO.File]::Delete($staleExe)
                [IO.Directory]::Delete($entry)
            } catch [UnauthorizedAccessException], [IO.IOException] {
                # Previous executable is still locked by an active process or dir is non-empty.
            }
        }
    }

    $method = $env:PYRN_INSTALL_METHOD
    if (!$method) { $method = 'auto' }
    $version = $env:PYRN_VERSION
    $dir = $env:PYRN_INSTALL_DIR
    for ($i = 0; $i -lt $args.Count; $i++) {
        switch -Regex ([string]$args[$i]) {
            '^--?native$' { $method = 'native' }
            '^--?python$' { $method = 'python' }
            '^--?version$' {
                if (++$i -ge $args.Count -or !$args[$i]) { throw '--version requires X.Y.Z' }
                $version = [string]$args[$i]
            }
            '^(-InstallDir|--install-dir)$' {
                if (++$i -ge $args.Count -or !$args[$i]) { throw '--install-dir requires an absolute path' }
                $dir = [string]$args[$i]
            }
            '^(-h|--?help)$' { 'Usage: install.ps1 [-Native|-Python] [-Version X.Y.Z] [-InstallDir C:\absolute\path]'; return }
            default { throw 'Unknown installer argument; see --help' }
        }
    }
    if ($version -and $version -cnotmatch "\A$versionPattern\z") { throw 'PYRN_VERSION must be a final X.Y.Z release' }
    $explicitVersion = [bool]$version
    if ($method -ceq 'python') { Install-PythonPyrn; return }
    if ($method -cnotin 'auto', 'native') { throw 'Unknown PYRN_INSTALL_METHOD' }
    if ([Environment]::OSVersion.Platform -ne 'Win32NT') { throw 'Use install.sh on Linux and macOS' }
    # The OS architecture can differ from the PowerShell process architecture under emulation.
    try { $machine = [Runtime.InteropServices.RuntimeInformation]::OSArchitecture.ToString() }
    catch { $machine = $env:PROCESSOR_ARCHITEW6432; if (!$machine) { $machine = $env:PROCESSOR_ARCHITECTURE } }
    switch ($machine) {
        { $_ -in 'X64', 'AMD64' } { $arch = 'x86_64' }
        'Arm64' { $arch = 'aarch64' }
        default { throw 'No native release for this architecture; select --python' }
    }
    $base = $env:PYRN_RELEASE_BASE_URL
    if (!$base) { $base = 'https://github.com/dariuszpanas/pyrn/releases' }
    $loopback = $base -cmatch '\Ahttp://127\.0\.0\.1:[0-9]+\z'
    if (!$loopback -and $base -cnotmatch '\Ahttps://[A-Za-z0-9.-]+(:[0-9]+)?(/[A-Za-z0-9._/-]*)?\z') { throw 'Release URL requires HTTPS or explicit loopback' }
    if (!$dir) {
        if (!$HOME) { throw 'Set --install-dir or PYRN_INSTALL_DIR when a user profile is unavailable' }
        $dir = Join-Path $HOME '.local/bin'
    }
    if ($dir -notmatch '\A([A-Za-z]:[/\\]|\\\\[^\\]+\\[^\\]+)') { throw '--install-dir requires an absolute path' }
    $dir = [IO.Directory]::CreateDirectory($dir).FullName
    $tmp = [IO.Directory]::CreateDirectory((Join-Path $dir ('.pyrn-install.' + [Guid]::NewGuid()))).FullName
    $archive = Join-Path $tmp 'archive.zip'
    $stage = Join-Path $tmp 'pyrn.exe'
    $dest = Join-Path $dir 'pyrn.exe'
    $receipt = Join-Path $dir '.pyrn-native-receipt'
    $stagedReceipt = Join-Path $tmp 'receipt'
    $backup = Join-Path $tmp 'previous-receipt'
    $previousExe = Join-Path $tmp 'previous.exe'
    $manifest = Join-Path $tmp 'manifest'
    $lock = Join-Path $dir '.pyrn-native-lock'
    $pendingLock = Join-Path $tmp 'lock'
    $locked = $false
    $client = $null
    try {
        Add-Type -AssemblyName System.Net.Http
        Add-Type -AssemblyName System.IO.Compression.FileSystem
        $handler = [Net.Http.HttpClientHandler]::new()
        $handler.AllowAutoRedirect = $false
        $client = [Net.Http.HttpClient]::new($handler)

        $release = $version
        if (!$release) {
            $release = Resolve-LatestVersion $base
            if (!$release) { throw 'Cannot identify the latest release; specify -Version X.Y.Z or select -Python' }
        }
        if (-not $explicitVersion -and $env:PYRN_CURRENT_VERSION -and $env:PYRN_CURRENT_VERSION -cmatch "\A$versionPattern\z") {
            if (Test-SemVerLess $release $env:PYRN_CURRENT_VERSION) {
                throw "Refusing to downgrade pyrn from $($env:PYRN_CURRENT_VERSION) to $release; specify -Version $release to downgrade explicitly"
            }
        }
        $asset = "pyrn-$release-$arch-pc-windows-msvc.zip"
        $manifestName = "pyrn-v$release-sha256.txt"
        if (!(Get-ReleaseFile "$base/download/v$release/$manifestName" $manifest 65536)) {
            throw "Native release checksum manifest unavailable for v$release; for a Python installation select -Python"
        }

        $raw = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($manifest))
        $expected = $null
        foreach ($rawLine in $raw.Split([char]10)) {
            $line = $rawLine.TrimEnd([char]13)
            if ($line.Length -eq 0) { continue }
            if ($line -cnotmatch '\A([0-9a-f]{64})  ([^\r\n]+)\z') { throw 'Invalid release checksum manifest' }
            if ($Matches[2] -ceq $asset) {
                if ($expected) { throw "Duplicate checksum entry for $asset" }
                $expected = $Matches[1]
            }
        }
        if (!$expected) { throw "Release checksum manifest missing entry for $asset" }

        if (!(Get-ReleaseFile "$base/download/v$release/$asset" $archive 134217728)) { throw "Native archive download failed ($asset)" }
        $actualArchive = Get-Sha256Hex $archive
        if ($actualArchive -cne $expected) { throw 'Native archive checksum mismatch' }

        $zip = [IO.Compression.ZipFile]::OpenRead($archive)
        try {
            $entry = $zip.GetEntry('pyrn.exe')
            if (!$entry) { throw 'Release archive missing pyrn.exe' }
            $inStream = $entry.Open()
            $outStream = [IO.File]::Open($stage, 'CreateNew', 'Write', 'None')
            try { $inStream.CopyTo($outStream) }
            finally {
                $outStream.Dispose()
                $inStream.Dispose()
            }
        } finally { $zip.Dispose() }

        $identity = & $stage --version
        if ($LASTEXITCODE -ne 0 -or @($identity).Count -ne 1 -or $identity -cne "pyrn $release") { throw 'Native executable version mismatch' }
        $actualBin = Get-Sha256Hex $stage

        [void][IO.Directory]::CreateDirectory($pendingLock)
        [IO.Directory]::Move($pendingLock, $lock)
        $locked = $true

        $exists = Test-Path -LiteralPath $dest
        if ($exists -or (Test-Path -LiteralPath $receipt)) {
            if (!$exists -or !(Test-Path -LiteralPath $receipt)) { throw 'Existing executable belongs to another installer' }
            Assert-RegularFile $dest
            Assert-RegularFile $receipt
            if ((Get-Item -LiteralPath $receipt).Length -gt 256) { throw 'Invalid install receipt' }
            $record = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($receipt))
            if ($record -cnotmatch "\Apyrn-native-install-v1 $versionPattern\n([0-9a-f]{64})  pyrn\.exe\n\z") { throw 'Invalid install receipt' }
            if ((Get-Sha256Hex $dest) -cne $Matches[4]) { throw 'Installed executable or receipt has changed' }
            $previousVersion = ($record.Split([char]10)[0] -replace '\Apyrn-native-install-v1 ', '')
            if (-not $explicitVersion -and (Test-SemVerLess $release $previousVersion)) {
                throw "Refusing to downgrade pyrn from $previousVersion to $release; specify -Version $release to downgrade explicitly"
            }
        }

        [IO.File]::WriteAllText($stagedReceipt, "pyrn-native-install-v1 $release`n$actualBin  pyrn.exe`n", [Text.Encoding]::ASCII)
        if ($exists) { [IO.File]::Replace($stagedReceipt, $receipt, $backup) }
        else { [IO.File]::Move($stagedReceipt, $receipt) }
        try {
            if ($exists) { [IO.File]::Replace($stage, $dest, $previousExe) }
            else { [IO.File]::Move($stage, $dest) }
        } catch {
            [IO.File]::Delete($receipt)
            if ($exists) { [IO.File]::Move($backup, $receipt) }
            throw
        }

        Remove-StaleInstallDirs $dir $tmp

        Write-Output "Installed pyrn $release at $dest"
        Install-PyrnCompletions $dest
        if ($env:PYRN_NO_MODIFY_PATH -ne '1') {
            try {
                $regSubKey = if ($env:PYRN_TEST_USER_ENV_REG_SUBKEY) { $env:PYRN_TEST_USER_ENV_REG_SUBKEY } else { 'Environment' }
                $envKey = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($regSubKey)
                try {
                    if (!$envKey) { throw 'Unable to open user Environment registry key' }
                    $rawUserPath = [string]$envKey.GetValue(
                        'Path',
                        '',
                        [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
                    )
                    $normTarget = Normalize-PathEntry $dir
                    $alreadyPresent = $false
                    foreach ($seg in ($rawUserPath -split ';')) {
                        if ((Normalize-PathEntry $seg) -ceq $normTarget) {
                            $alreadyPresent = $true
                            break
                        }
                    }
                    if (-not $alreadyPresent) {
                        $trimmedExisting = $rawUserPath.TrimEnd(';')
                        $updatedPath = if ([string]::IsNullOrEmpty($trimmedExisting)) { $dir } else { "$dir;$trimmedExisting" }
                        $envKey.SetValue('Path', $updatedPath, [Microsoft.Win32.RegistryValueKind]::ExpandString)
                        Send-EnvironmentChangeBroadcast
                        Write-Output 'Open a new terminal to use pyrn.'
                    }
                } finally {
                    if ($envKey) { $envKey.Dispose() }
                }
            } catch {
                [Console]::Error.WriteLine('Could not update your user PATH. Add the installation directory to PATH manually.')
                $quoted = [System.Management.Automation.Language.CodeGeneration]::EscapeSingleQuotedStringContent($dir)
                Write-Output "To use pyrn in this PowerShell session, run:`n  `$env:Path = '$quoted;' + `$env:Path"
            }
        }
    } finally {
        try {
            if ($client) { $client.Dispose() }
            foreach ($file in $manifest, $archive, $stage, $stagedReceipt, $backup) {
                if ([IO.File]::Exists($file)) { [IO.File]::Delete($file) }
            }
            if ([IO.Directory]::Exists($pendingLock)) { [IO.Directory]::Delete($pendingLock) }
            if ([IO.File]::Exists($previousExe)) {
                try { [IO.File]::Delete($previousExe) }
                catch [UnauthorizedAccessException], [IO.IOException] { }
            }
            if ([IO.Directory]::Exists($tmp)) {
                try { [IO.Directory]::Delete($tmp) }
                catch [UnauthorizedAccessException], [IO.IOException] { }
            }
        } finally {
            if ($locked) { [IO.Directory]::Delete($lock) }
        }
    }
} @args
