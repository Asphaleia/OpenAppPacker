using System;
using System.Windows.Forms;
using OpenAppPacker.Engine;
using OpenAppPacker.Snapshots;

namespace OpenAppPacker
{
    internal static class Program
    {
        [STAThread]
        private static int Main(string[] args)
        {
            // A headless build switch, used to prove the GUI builds the same bytes
            // as the console front end. The windowed app is the default path.
            if (PackCommand.IsPackCommand(args))
            {
                return PackCommand.Run(args);
            }

            // Snapshot capture and diff, with the same hidden-switch treatment: the GUI's
            // code paths driven by a script so the round trip is provable from a console.
            if (SnapshotCommand.IsSnapshotCommand(args))
            {
                return SnapshotCommand.Run(args);
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            // Opt into Windows dark mode before the first window exists, so native
            // scrollbars, combo boxes and the title bar follow the app palette.
            OpenAppPacker.Controls.NativeDark.EnableAppDarkMode();
            Application.Run(new MainForm(args != null && args.Length > 0 ? args[0] : null));
            return 0;
        }
    }
}
