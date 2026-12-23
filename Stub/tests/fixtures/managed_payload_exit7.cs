// CAgent managed test payload #2: same entry-point shape, but returns 7 so the
// test can prove the managed exit code travels back through
// Assembly.EntryPoint.Invoke -> bootstrap Run -> ExecuteInDefaultAppDomain ->
// cag_clr_execute(exit_code).

using System;

namespace CagClr.Payload7
{
    public static class Program
    {
        public static int Main(string[] args)
        {
            Console.WriteLine("MANAGED_PAYLOAD_EXIT7");
            Console.WriteLine("managed_payload_exit7: args=" + (args == null ? "<null>" : args.Length.ToString()));
            Console.WriteLine("managed_payload_exit7: exit=7");
            return 7;
        }
    }
}
