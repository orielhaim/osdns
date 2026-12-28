# Run only on a disposable CI VM or Windows Sandbox. Never select its uplink.
param([string]$TestBinaryDirectory, [switch]$ResolverLab)

$ErrorActionPreference = 'Stop'
if ($env:GITHUB_ACTIONS -ne 'true' -and
    ($env:OSDNS_LAB_BACKEND -ne 'disposable-windows' -or $env:OSDNS_ALLOW_SYSTEM_MUTATION -ne '1')) {
    throw 'Requires an explicitly opted-in disposable Windows guest'
}
if ($ResolverLab -and (!$TestBinaryDirectory -or $env:OSDNS_LAB_BACKEND -ne 'disposable-windows' -or (Get-NetAdapter))) {
    throw 'Resolver tests require prebuilt binaries and an isolated guest without an uplink'
}
$adapterName = 'osdns-ci-loopback'
if (Get-NetAdapter -Name $adapterName -ErrorAction SilentlyContinue) {
    throw "Refusing to reuse existing adapter $adapterName"
}

Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Text;
public static class OsdnsLoopback {
    [StructLayout(LayoutKind.Sequential)]
    struct DeviceInfo { public uint Size; public Guid ClassGuid; public uint DevInst; public UIntPtr Reserved; }
    [DllImport("setupapi.dll", SetLastError=true)]
    static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid cls, IntPtr parent);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool SetupDiCreateDeviceInfo(IntPtr set, string name, ref Guid cls, string description, IntPtr parent, uint flags, ref DeviceInfo info);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool SetupDiSetDeviceRegistryProperty(IntPtr set, ref DeviceInfo info, uint property, byte[] buffer, uint size);
    [DllImport("setupapi.dll", SetLastError=true)]
    static extern bool SetupDiCallClassInstaller(uint function, IntPtr set, ref DeviceInfo info);
    [DllImport("setupapi.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool SetupDiGetDeviceInstanceId(IntPtr set, ref DeviceInfo info, StringBuilder id, uint size, out uint required);
    [DllImport("setupapi.dll")]
    static extern bool SetupDiDestroyDeviceInfoList(IntPtr set);
    [DllImport("newdev.dll", CharSet=CharSet.Unicode, SetLastError=true)]
    static extern bool UpdateDriverForPlugAndPlayDevices(IntPtr parent, string hardware, string inf, uint flags, out bool reboot);
    static void Check(bool ok) { if (!ok) throw new Win32Exception(Marshal.GetLastWin32Error()); }
    public static string Create(string inf) {
        Guid cls = new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
        IntPtr set = SetupDiCreateDeviceInfoList(ref cls, IntPtr.Zero);
        if (set == new IntPtr(-1)) throw new Win32Exception(Marshal.GetLastWin32Error());
        DeviceInfo info = new DeviceInfo { Size = (uint)Marshal.SizeOf(typeof(DeviceInfo)) };
        bool registered = false;
        try {
            Check(SetupDiCreateDeviceInfo(set, "Net", ref cls, "osdns CI loopback", IntPtr.Zero, 1, ref info));
            byte[] hardware = Encoding.Unicode.GetBytes("*MSLOOP\0\0");
            Check(SetupDiSetDeviceRegistryProperty(set, ref info, 1, hardware, (uint)hardware.Length));
            Check(SetupDiCallClassInstaller(0x19, set, ref info)); // DIF_REGISTERDEVICE
            registered = true;
            bool reboot;
            Check(UpdateDriverForPlugAndPlayDevices(IntPtr.Zero, "*MSLOOP", inf, 5, out reboot));
            if (reboot) throw new Exception("Loopback installation requires a reboot");
            var id = new StringBuilder(512);
            uint required;
            Check(SetupDiGetDeviceInstanceId(set, ref info, id, 512, out required));
            return id.ToString();
        } catch {
            if (registered) SetupDiCallClassInstaller(5, set, ref info); // DIF_REMOVE
            throw;
        } finally { SetupDiDestroyDeviceInfoList(set); }
    }
}
'@

$deviceId = [OsdnsLoopback]::Create("$env:windir\INF\netloop.inf")
try {
    $deadline = (Get-Date).AddSeconds(30)
    do {
        $adapter = Get-CimInstance Win32_NetworkAdapter | Where-Object PNPDeviceID -EQ $deviceId
        if ($adapter.NetConnectionID) { break }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    if (!$adapter.NetConnectionID) { throw "Loopback adapter did not appear: $deviceId" }
    Rename-NetAdapter -Name $adapter.NetConnectionID -NewName $adapterName
    Set-NetIPInterface -InterfaceAlias $adapterName -AddressFamily IPv4 -Dhcp Disabled
    New-NetIPAddress -InterfaceAlias $adapterName -IPAddress 192.0.2.1 -PrefixLength 24 | Out-Null
    Set-DnsClientServerAddress -InterfaceAlias $adapterName -ResetServerAddresses
    $env:OSDNS_TEST_INTERFACE = $adapterName
    $env:OSDNS_ALLOW_SYSTEM_MUTATION = '1'
    if ($TestBinaryDirectory) {
        foreach ($name in 'backend_matrix', 'windows') {
            & (Join-Path $TestBinaryDirectory "$name.exe") --nocapture --test-threads=1
            if ($LASTEXITCODE -ne 0) { throw "$name tests failed ($LASTEXITCODE)" }
        }
        if ($ResolverLab) {
            $addresses = @('192.0.2.53', '198.51.100.53', '203.0.113.53', '2001:db8::53')
            foreach ($address in $addresses) {
                $prefix = if ($address.Contains(':')) { 64 } else { 24 }
                New-NetIPAddress -InterfaceAlias $adapterName -IPAddress $address -PrefixLength $prefix | Out-Null
            }
            $deadline = (Get-Date).AddSeconds(20)
            do {
                $ready = Get-NetIPAddress -InterfaceAlias $adapterName -AddressState Preferred |
                    Where-Object { $addresses -contains $_.IPAddress }
                if ($ready.Count -eq $addresses.Count) { break }
                Start-Sleep -Milliseconds 100
            } while ((Get-Date) -lt $deadline)
            if ($ready.Count -ne $addresses.Count) { throw 'Test addresses are unavailable' }
            Set-DnsClientServerAddress -InterfaceAlias $adapterName -ServerAddresses '192.0.2.53'
            $options = @{
                FilePath = Join-Path $TestBinaryDirectory 'dns_lab.exe'
                ArgumentList = 'windows::adapter_and_nrpt_selection windows::offline_adapter_recovery --ignored --exact --nocapture --test-threads=1'
                RedirectStandardOutput = Join-Path $env:TEMP 'osdns-lab.out'
                RedirectStandardError = Join-Path $env:TEMP 'osdns-lab.err'
            }
            $test = Start-Process @options -WindowStyle Hidden -PassThru -Wait
            Get-Content -Encoding utf8 -LiteralPath $options.RedirectStandardOutput, $options.RedirectStandardError
            if ($test.ExitCode -ne 0) { throw "Windows resolver test failed ($($test.ExitCode))" }
        }
    } else {
        cargo test --locked --all-features --test backend_matrix --test windows -- --nocapture --test-threads=1
        if ($LASTEXITCODE -ne 0) { throw "Windows integration tests failed ($LASTEXITCODE)" }
    }
} finally {
    pnputil /remove-device $deviceId
    if ($LASTEXITCODE -ne 0) { throw "Failed to remove disposable adapter $deviceId" }
    Remove-Item Env:OSDNS_TEST_INTERFACE -ErrorAction SilentlyContinue
    Remove-Item Env:OSDNS_ALLOW_SYSTEM_MUTATION -ErrorAction SilentlyContinue
}
