// CAgent managed bootstrap (clr_bootstrap.dll).
//
// ICLRRuntimeHost::ExecuteInDefaultAppDomain can only call
//     public static int Method(string)
// on the default AppDomain, so the native host points it at this shim and
// passes the real target assembly path as the string argument.  The shim loads
// that assembly, invokes its entry point and returns the entry point's int
// result, which the native side receives as the managed exit code.
//
// Built by CMake with the .NET Framework csc.exe (/target:library
// /platform:anycpu), so it must stay C# 5 compatible (csc 4.0.30319).

using System;
using System.Reflection;

namespace CagClr
{
    public static class Bootstrap
    {
        public static int Run(string arg)
        {
            if (arg == null || arg.Length == 0)
            {
                Console.Error.WriteLine("clr_bootstrap: missing assembly path argument");
                return 2;
            }

            Assembly assembly;
            try
            {
                assembly = Assembly.LoadFrom(arg);
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("clr_bootstrap: LoadFrom('" + arg + "') failed: " + ex);
                return 3;
            }

            MethodInfo entry = assembly.EntryPoint;
            if (entry == null)
            {
                Console.Error.WriteLine("clr_bootstrap: '" + arg + "' has no entry point");
                return 4;
            }

            object[] parameters = null;
            ParameterInfo[] ps = entry.GetParameters();
            if (ps.Length == 1)
            {
                if (ps[0].ParameterType == typeof(string[]))
                {
                    // Forward the process command line (the stub patched
                    // GetCommandLine/PEB before invoking the bootstrap):
                    // everything after argv[0] becomes the managed args array.
                    string[] cmd = Environment.GetCommandLineArgs();
                    string[] args = new string[cmd.Length > 0 ? cmd.Length - 1 : 0];
                    if (cmd.Length > 1)
                        Array.Copy(cmd, 1, args, 0, cmd.Length - 1);
                    parameters = new object[] { args };
                }
                else
                {
                    Console.Error.WriteLine("clr_bootstrap: unsupported entry point parameter: " +
                                            ps[0].ParameterType);
                    return 5;
                }
            }
            else if (ps.Length != 0)
            {
                Console.Error.WriteLine("clr_bootstrap: unsupported entry point parameter count: " +
                                        ps.Length);
                return 5;
            }

            object result;
            try
            {
                result = entry.Invoke(null, parameters);
            }
            catch (TargetInvocationException tie)
            {
                Console.Error.WriteLine("clr_bootstrap: entry point threw: " + tie.InnerException);
                return 6;
            }
            catch (Exception ex)
            {
                Console.Error.WriteLine("clr_bootstrap: entry point invocation failed: " + ex);
                return 6;
            }

            if (result is int)
                return (int)result;

            // void Main() -> success.
            return 0;
        }
    }
}
