// Warden's Windows launcher: what the Desktop and Start Menu shortcuts run.
//
// warden.exe is a console program (so `warden scan` works in a terminal and
// returns an exit code). Started from a shortcut, a console program opens a
// terminal window that stays up for as long as it runs. This tiny windowed
// program starts `warden.exe gui` with no console window at all and exits;
// Warden then shows only its own app window.
//
// Built in CI with the C# compiler that ships with Windows (.NET Framework 4.x):
//   csc /target:winexe /win32icon:assets\warden.ico /out:warden-launcher.exe WardenLauncher.cs
using System;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Windows.Forms;

[assembly: AssemblyTitle("Warden")]
[assembly: AssemblyProduct("Warden")]
[assembly: AssemblyDescription("Opens the Warden malware scanner")]
[assembly: AssemblyCompany("Warden contributors")]
[assembly: AssemblyCopyright("Apache-2.0")]

static class WardenLauncher
{
    [STAThread]
    static int Main(string[] args)
    {
        string dir = AppDomain.CurrentDomain.BaseDirectory;
        string exe = Path.Combine(dir, "warden.exe");
        if (!File.Exists(exe))
        {
            MessageBox.Show("Warden could not start: warden.exe is missing from\n" + dir +
                            "\n\nReinstall Warden to fix this.", "Warden",
                            MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        ProcessStartInfo psi = new ProcessStartInfo(exe, "gui");
        psi.UseShellExecute = false;
        psi.CreateNoWindow = true;
        psi.WorkingDirectory = dir;
        // Tells Warden that nobody can see its console, so problems at start-up
        // are shown in a message box instead.
        psi.EnvironmentVariables["WARDEN_NO_CONSOLE"] = "1";
        try
        {
            Process.Start(psi);
        }
        catch (Exception e)
        {
            MessageBox.Show("Warden could not start:\n" + e.Message, "Warden",
                            MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        return 0;
    }
}
