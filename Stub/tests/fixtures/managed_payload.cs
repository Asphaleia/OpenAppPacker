// CAgent managed test payload: proves a real .NET Framework EXE, built from
// source by csc.exe, is loaded and executed inside the CAgent process by the
// native CLR host.  Prints a marker the test asserts on and returns 0.

using System;

namespace CagClr.Payload
{
    public static class Program
    {
        public static int Main(string[] args)
        {
            Console.WriteLine("MANAGED_PAYLOAD_OK");
            Console.WriteLine("managed_payload: args=" + (args == null ? "<null>" : args.Length.ToString()));
            Console.WriteLine("managed_payload: clr=" + Environment.Version);
            Console.WriteLine("managed_payload: exit=0");
            return 0;
        }
    }
}
