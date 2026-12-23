// Managed payload for the CAgent stub integration test.
//
// CAgent puts this assembly at Z:\managed_integration.exe, the data file at
// Z:\data\config.txt and the registry key at HKLM\Software\CAgentDemo. None of
// it exists on disk. Both checks must pass before the marker is printed.
//
// Built by CMake with the .NET Framework csc.exe (/target:exe /platform:anycpu),
// so it must stay C# 5 compatible.

using System;
using System.IO;
using Microsoft.Win32;

public static class ManagedIntegration
{
    public static int Main()
    {
        string config;
        try
        {
            config = File.ReadAllText(@"Z:\data\config.txt");
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("MANAGED_FAIL: reading Z:\\data\\config.txt: " + ex.Message);
            return 1;
        }

        if (config.Trim() != "cfg=42")
        {
            Console.Error.WriteLine("MANAGED_FAIL: config.txt content is '" + config + "'");
            return 2;
        }
        Console.WriteLine("MANAGED_CONFIG_OK");

        object greeting;
        try
        {
            using (RegistryKey key = Registry.LocalMachine.OpenSubKey(@"Software\CAgentDemo"))
            {
                if (key == null)
                {
                    Console.Error.WriteLine("MANAGED_FAIL: HKLM\\Software\\CAgentDemo missing");
                    return 3;
                }
                greeting = key.GetValue("Greeting");
            }
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("MANAGED_FAIL: opening HKLM\\Software\\CAgentDemo: " + ex.Message);
            return 4;
        }

        if (!(greeting is string) || (string)greeting != "hello-registry")
        {
            Console.Error.WriteLine("MANAGED_FAIL: Greeting value is '" + (greeting == null ? "<null>" : greeting.ToString()) + "'");
            return 5;
        }
        Console.WriteLine("MANAGED_REG_OK");

        Console.WriteLine("MANAGED_INTEGRATION_OK");
        return 0;
    }
}
