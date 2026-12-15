using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace ClaudeProxyLauncher
{
    internal static class Program
    {
        private const string ProxyArg = "--proxy-server=http://127.0.0.1:7897";
        private const string PackagesRegPath = @"Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages";
        private const string Prefix = "Claude_";
        private const string Suffix = "__pzs8sxrjxfjjc";

        [STAThread]
        private static int Main(string[] args)
        {
            string claudeExe = FindClaudeExeFromRegistry();
            if (string.IsNullOrEmpty(claudeExe))
            {
                claudeExe = FindClaudeExeFromPowerShell();
            }

            if (string.IsNullOrEmpty(claudeExe) || !File.Exists(claudeExe))
            {
                MessageBox.Show(
                    "Claude Desktop MSIX installation not found.",
                    "Claude Proxy Launcher",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                return 1;
            }

            ProcessStartInfo psi = new ProcessStartInfo();
            psi.FileName = claudeExe;
            psi.Arguments = BuildArguments(args);
            psi.WorkingDirectory = Path.GetDirectoryName(claudeExe);
            psi.UseShellExecute = false;

            try
            {
                Process.Start(psi);
                return 0;
            }
            catch (Exception ex)
            {
                MessageBox.Show(
                    "Failed to launch Claude Desktop: " + ex.Message,
                    "Claude Proxy Launcher",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error);
                return 2;
            }
        }

        private static string FindClaudeExeFromRegistry()
        {
            try
            {
                using (RegistryKey hkcu = RegistryKey.OpenBaseKey(RegistryHive.CurrentUser, RegistryView.Registry64))
                using (RegistryKey baseKey = hkcu.OpenSubKey(PackagesRegPath))
                {
                    if (baseKey == null)
                    {
                        return null;
                    }

                    string[] subNames = baseKey.GetSubKeyNames();
                    List<KeyValuePair<Version, string>> candidates = new List<KeyValuePair<Version, string>>();

                    foreach (string name in subNames)
                    {
                        if (name.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase) &&
                            name.EndsWith(Suffix, StringComparison.OrdinalIgnoreCase))
                        {
                            int firstUnderscore = name.IndexOf('_');
                            int secondUnderscore = name.IndexOf('_', firstUnderscore + 1);
                            if (secondUnderscore > firstUnderscore + 1)
                            {
                                string verStr = name.Substring(firstUnderscore + 1, secondUnderscore - firstUnderscore - 1);
                                Version ver;
                                if (!Version.TryParse(verStr, out ver))
                                {
                                    ver = new Version(0, 0, 0, 0);
                                }

                                using (RegistryKey pkgKey = baseKey.OpenSubKey(name))
                                {
                                    if (pkgKey != null)
                                    {
                                        string root = pkgKey.GetValue("PackageRootFolder") as string;
                                        if (!string.IsNullOrEmpty(root))
                                        {
                                            candidates.Add(new KeyValuePair<Version, string>(ver, root));
                                        }
                                    }
                                }
                            }
                        }
                    }

                    candidates.Sort(delegate(KeyValuePair<Version, string> a, KeyValuePair<Version, string> b)
                    {
                        return b.Key.CompareTo(a.Key);
                    });

                    foreach (KeyValuePair<Version, string> item in candidates)
                    {
                        string exe = Path.Combine(Path.Combine(item.Value, "app"), "claude.exe");
                        if (File.Exists(exe))
                        {
                            return exe;
                        }
                    }
                }
            }
            catch
            {
            }

            return null;
        }

        private static string FindClaudeExeFromPowerShell()
        {
            try
            {
                ProcessStartInfo psi = new ProcessStartInfo();
                psi.FileName = "powershell.exe";
                psi.Arguments = "-NoProfile -Command \"(Get-AppxPackage -Name Claude | Sort-Object Version -Descending | Select-Object -First 1).InstallLocation\"";
                psi.CreateNoWindow = true;
                psi.UseShellExecute = false;
                psi.RedirectStandardOutput = true;

                using (Process p = Process.Start(psi))
                {
                    if (p == null)
                    {
                        return null;
                    }

                    string output = p.StandardOutput.ReadToEnd();
                    if (!p.WaitForExit(15000))
                    {
                        try { p.Kill(); } catch { }
                        return null;
                    }

                    if (!string.IsNullOrEmpty(output))
                    {
                        string root = output.Trim();
                        if (!string.IsNullOrEmpty(root))
                        {
                            string exe = Path.Combine(Path.Combine(root, "app"), "claude.exe");
                            if (File.Exists(exe))
                            {
                                return exe;
                            }
                        }
                    }
                }
            }
            catch
            {
            }

            return null;
        }

        private static string BuildArguments(string[] args)
        {
            StringBuilder sb = new StringBuilder(ProxyArg);
            if (args != null)
            {
                foreach (string arg in args)
                {
                    if (arg != null)
                    {
                        sb.Append(' ');
                        sb.Append(QuoteArg(arg));
                    }
                }
            }
            return sb.ToString();
        }

        private static string QuoteArg(string arg)
        {
            if (arg.Length == 0)
            {
                return "\"\"";
            }

            bool needsQuotes = false;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == ' ' || c == '\t' || c == '"')
                {
                    needsQuotes = true;
                    break;
                }
            }

            if (!needsQuotes)
            {
                return arg;
            }

            StringBuilder sb = new StringBuilder();
            sb.Append('"');
            int backslashes = 0;
            for (int i = 0; i < arg.Length; i++)
            {
                char c = arg[i];
                if (c == '\\')
                {
                    backslashes++;
                }
                else if (c == '"')
                {
                    sb.Append('\\', backslashes * 2 + 1);
                    sb.Append('"');
                    backslashes = 0;
                }
                else
                {
                    if (backslashes > 0)
                    {
                        sb.Append('\\', backslashes);
                        backslashes = 0;
                    }
                    sb.Append(c);
                }
            }
            if (backslashes > 0)
            {
                sb.Append('\\', backslashes * 2);
            }
            sb.Append('"');
            return sb.ToString();
        }
    }
}
