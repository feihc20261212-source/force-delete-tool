using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace ForceDeleteTool
{
    static class Native
    {
        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        public static extern bool MoveFileEx(string lpExistingFileName, string lpNewFileName, int dwFlags);
        public const int MOVEFILE_DELAY_UNTIL_REBOOT = 0x4;
    }

    static class Safe
    {
        public static bool IsElevated()
        {
            try
            {
                using (WindowsIdentity id = WindowsIdentity.GetCurrent())
                {
                    return new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator);
                }
            }
            catch { return false; }
        }

        static string Norm(string p)
        {
            p = Path.GetFullPath(p);
            if (p.Length > 3) p = p.TrimEnd('\\');
            return p;
        }

        public static bool IsRoot(string p)
        {
            string root = Path.GetPathRoot(p);
            if (root == null) return false;
            return string.Equals(root.TrimEnd('\\'), p.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase);
        }

        public static string BlockReason(string[] paths)
        {
            string win = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            string pf = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles);
            string pf86 = Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86);
            string pd = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);
            string prof = Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
            string users = Path.GetDirectoryName(prof);
            string[] prot = new string[] { win, pf, pf86, pd, users };

            foreach (string raw in paths)
            {
                string p;
                try { p = Norm(raw); }
                catch { return "路徑無效：" + raw; }

                if (IsRoot(p)) return "不能刪除整個磁碟：" + p;

                foreach (string s in prot)
                {
                    if (s == null || s.Length == 0) continue;
                    string n = Norm(s);
                    if (string.Equals(p, n, StringComparison.OrdinalIgnoreCase))
                        return "這是受保護的系統資料夾，不准刪：" + p;
                    if (n.StartsWith(p + "\\", StringComparison.OrdinalIgnoreCase))
                        return "這個路徑包含受保護的系統資料夾，不准刪：" + p;
                }
            }
            return null;
        }
    }

    public class DeleteOutcome
    {
        public int Deleted;
        public List<string> Errors = new List<string>();
        public List<string> Reboot = new List<string>();
    }

    static class Deleter
    {
        static void ClearAttr(string p, bool isDir)
        {
            try
            {
                FileAttributes a = File.GetAttributes(p);
                FileAttributes na = a & ~(FileAttributes.ReadOnly | FileAttributes.Hidden | FileAttributes.System);
                if (na != a) File.SetAttributes(p, na);
            }
            catch { }
        }

        static void Run(string exe, string args)
        {
            try
            {
                ProcessStartInfo si = new ProcessStartInfo(exe, args);
                si.UseShellExecute = false;
                si.CreateNoWindow = true;
                si.RedirectStandardOutput = true;
                si.RedirectStandardError = true;
                using (Process pr = Process.Start(si))
                {
                    if (pr != null) pr.WaitForExit(30000);
                }
            }
            catch { }
        }

        static void TryTakeOwn(string p)
        {
            Run("takeown", "/f \"" + p + "\" /a /r /d y");
            Run("icacls", "\"" + p + "\" /grant *S-1-5-32-544:(OI)(CI)F /t /c /q");
        }

        static string LP(string p)
        {
            if (p.StartsWith(@"\\?\")) return p;
            if (p.StartsWith(@"\\")) return @"\\?\" + p.Substring(2);
            if (p.Length > 240) return @"\\?\" + p;
            return p;
        }

        static string XP(string p)
        {
            if (p.StartsWith(@"\\?\")) return p;
            if (p.StartsWith(@"\\.\")) return p;
            if (p.StartsWith(@"\\")) return @"\\?\" + p.Substring(2);
            if (p.Length >= 2 && p[1] == ':') return @"\\?\" + p;
            return p;
        }

        static bool TryRenameTrivia(string p, out string moved)
        {
            moved = null;
            try
            {
                string trimmed = p.TrimEnd('\\');
                if (trimmed.Length == 0) return false;
                if (!trimmed.EndsWith(" ") && !trimmed.EndsWith(".")) return false;
                string parent = Path.GetDirectoryName(trimmed);
                if (string.IsNullOrEmpty(parent)) return false;
                string dest = Path.Combine(parent, ".fdel_" + Guid.NewGuid().ToString("N"));
                if (Native.MoveFileEx(XP(trimmed), XP(dest), 0))
                {
                    moved = dest;
                    return true;
                }
            }
            catch { }
            return false;
        }

        static bool ScheduleReboot(string p, DeleteOutcome o)
        {
            if (Native.MoveFileEx(LP(p), null, Native.MOVEFILE_DELAY_UNTIL_REBOOT))
            {
                o.Reboot.Add(p);
                return true;
            }
            return false;
        }

        static void DeleteFileForce(string f, DeleteOutcome o)
        {
            string renamed;
            if (TryRenameTrivia(f, out renamed))
            {
                DeleteFileForce(renamed, o);
                return;
            }
            try
            {
                ClearAttr(f, false);
                File.Delete(LP(f));
                o.Deleted++;
                return;
            }
            catch (UnauthorizedAccessException)
            {
                TryTakeOwn(f);
                try
                {
                    ClearAttr(f, false);
                    File.Delete(LP(f));
                    o.Deleted++;
                    return;
                }
                catch (Exception e2)
                {
                    string moved;
                    if (TryRenameTrivia(f, out moved))
                    {
                        DeleteFileForce(moved, o);
                        return;
                    }
                    if (ScheduleReboot(f, o)) return;
                    o.Errors.Add(f + " → " + e2.Message + "（排定重啟後刪除也失敗，請用管理員身分執行）");
                    return;
                }
            }
            catch (Exception e)
            {
                string moved;
                if (TryRenameTrivia(f, out moved))
                {
                    DeleteFileForce(moved, o);
                    return;
                }
                if (ScheduleReboot(f, o)) return;
                o.Errors.Add(f + " → " + e.Message + "（排定重啟後刪除也失敗，請用管理員身分執行）");
            }
        }

        static void DeleteDir(string dir, DeleteOutcome o)
        {
            string renamed;
            if (TryRenameTrivia(dir, out renamed))
            {
                DeleteDir(renamed, o);
                return;
            }
            string[] files = null;
            string[] dirs = null;
            try
            {
                ClearAttr(dir, true);
                files = Directory.GetFiles(dir);
                dirs = Directory.GetDirectories(dir);
            }
            catch (UnauthorizedAccessException)
            {
                TryTakeOwn(dir);
                try
                {
                    files = Directory.GetFiles(dir);
                    dirs = Directory.GetDirectories(dir);
                }
                catch (Exception e)
                {
                    string moved;
                    if (TryRenameTrivia(dir, out moved))
                    {
                        DeleteDir(moved, o);
                        return;
                    }
                    o.Errors.Add(dir + " → " + e.Message);
                    return;
                }
            }
            catch (Exception e)
            {
                string moved;
                if (TryRenameTrivia(dir, out moved))
                {
                    DeleteDir(moved, o);
                    return;
                }
                o.Errors.Add(dir + " → " + e.Message);
                return;
            }

            foreach (string f in files) DeleteFileForce(f, o);
            foreach (string d in dirs) DeleteDir(d, o);

            try
            {
                if (Directory.GetFileSystemEntries(dir).Length > 0)
                {
                    if (!ScheduleReboot(dir, o))
                        o.Errors.Add(dir + " → 資料夾內仍有項目，且排定重啟後刪除失敗（請用管理員身分執行）");
                    return;
                }
                Directory.Delete(dir, false);
            }
            catch (Exception e)
            {
                o.Errors.Add(dir + " → " + e.Message);
            }
        }

        public static DeleteOutcome DeleteAll(string[] roots)
        {
            DeleteOutcome o = new DeleteOutcome();
            foreach (string r in roots)
            {
                try
                {
                    if (Directory.Exists(r)) DeleteDir(r, o);
                    else if (File.Exists(r)) DeleteFileForce(r, o);
                    else o.Errors.Add(r + " → 項目不存在");
                }
                catch (Exception e)
                {
                    o.Errors.Add(r + " → " + e.Message);
                }
            }
            return o;
        }
    }

    static class Report
    {
        public static string Summary(DeleteOutcome o)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("已刪除檔案：" + o.Deleted + " 個");
            sb.AppendLine("重啟後刪除： " + o.Reboot.Count + " 項");
            sb.AppendLine("失敗：       " + o.Errors.Count + " 項");
            if (o.Reboot.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("以下項目被鎖定，已排定重啟後刪除（重啟前檔案仍在）：");
                for (int i = 0; i < o.Reboot.Count && i < 8; i++) sb.AppendLine("  " + o.Reboot[i]);
            }
            if (o.Errors.Count > 0)
            {
                sb.AppendLine();
                sb.AppendLine("失敗明細：");
                for (int i = 0; i < o.Errors.Count && i < 12; i++) sb.AppendLine("  " + o.Errors[i]);
                if (o.Errors.Count > 12) sb.AppendLine("  ...另外 " + (o.Errors.Count - 12) + " 項，看紀錄檔");
            }
            return sb.ToString();
        }

        public static string ConfirmText(List<string> paths)
        {
            StringBuilder sb = new StringBuilder();
            sb.AppendLine("要永久刪除以下 " + paths.Count + " 項：");
            for (int i = 0; i < paths.Count && i < 8; i++) sb.AppendLine("  " + paths[i]);
            if (paths.Count > 8) sb.AppendLine("  ...另外 " + (paths.Count - 8) + " 項");
            sb.AppendLine();
            sb.AppendLine("資料夾會連內容一起刪除。");
            sb.AppendLine("不進資源回收筒，刪了就救不回來。");
            return sb.ToString();
        }

        public static void WriteLog(List<string> paths, DeleteOutcome o, string exeDir)
        {
            try
            {
                StringBuilder sb = new StringBuilder();
                sb.AppendLine("=== " + DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + " ===");
                foreach (string p in paths) sb.AppendLine("目標: " + p);
                sb.AppendLine(Summary(o));
                File.AppendAllText(Path.Combine(exeDir, "強制刪除_紀錄.txt"), sb.ToString(), Encoding.UTF8);
            }
            catch { }
        }
    }

    public class MainForm : Form
    {
        Label lblAdmin;
        Panel dropPanel;
        Label lblDrop;
        TextBox txtLog;

        public MainForm()
        {
            Text = "強制刪除（把檔案拖進來）";
            Width = 680;
            Height = 500;
            MinimumSize = new Size(540, 420);
            StartPosition = FormStartPosition.CenterScreen;
            Font = new Font("Microsoft JhengHei UI", 10F);

            lblAdmin = new Label();
            lblAdmin.Dock = DockStyle.Top;
            lblAdmin.Height = 30;
            lblAdmin.TextAlign = ContentAlignment.MiddleLeft;
            lblAdmin.Padding = new Padding(10, 0, 0, 0);
            lblAdmin.Text = Safe.IsElevated()
                ? "管理員權限：是"
                : "管理員權限：否（碰到系統保護項目，請關掉後右鍵「以管理員身分執行」）";

            txtLog = new TextBox();
            txtLog.Dock = DockStyle.Bottom;
            txtLog.Height = 130;
            txtLog.Multiline = true;
            txtLog.ReadOnly = true;
            txtLog.ScrollBars = ScrollBars.Vertical;
            txtLog.BackColor = Color.FromArgb(250, 250, 250);
            txtLog.Font = new Font("Microsoft JhengHei UI", 9F);

            dropPanel = new Panel();
            dropPanel.Dock = DockStyle.Fill;
            dropPanel.BackColor = Color.White;
            dropPanel.AllowDrop = true;
            dropPanel.Paint += PanelPaint;

            lblDrop = new Label();
            lblDrop.Dock = DockStyle.Fill;
            lblDrop.TextAlign = ContentAlignment.MiddleCenter;
            lblDrop.AllowDrop = true;
            lblDrop.Text = "把要刪除的檔案或資料夾\r\n直接拖到這個視窗\r\n\r\n永久刪除，不進資源回收筒";

            dropPanel.Controls.Add(lblDrop);
            dropPanel.DragEnter += OnDragEnter;
            dropPanel.DragDrop += OnDragDrop;
            lblDrop.DragEnter += OnDragEnter;
            lblDrop.DragDrop += OnDragDrop;
            this.DragEnter += OnDragEnter;
            this.DragDrop += OnDragDrop;
            this.AllowDrop = true;

            Controls.Add(dropPanel);
            Controls.Add(txtLog);
            Controls.Add(lblAdmin);
        }

        void PanelPaint(object sender, PaintEventArgs e)
        {
            using (Pen pen = new Pen(Color.FromArgb(120, 144, 156), 2))
            {
                pen.DashStyle = System.Drawing.Drawing2D.DashStyle.Dash;
                Rectangle r = dropPanel.ClientRectangle;
                r.Width -= 5; r.Height -= 5; r.X += 2; r.Y += 2;
                e.Graphics.DrawRectangle(pen, r);
            }
        }

        void OnDragEnter(object sender, DragEventArgs e)
        {
            if (e.Data.GetDataPresent(DataFormats.FileDrop)) e.Effect = DragDropEffects.Copy;
            else e.Effect = DragDropEffects.None;
        }

        void OnDragDrop(object sender, DragEventArgs e)
        {
            string[] files = e.Data.GetData(DataFormats.FileDrop) as string[];
            if (files == null || files.Length == 0) return;
            StartDelete(files);
        }

        void StartDelete(string[] files)
        {
            List<string> ok = new List<string>();
            foreach (string f in files)
            {
                if (File.Exists(f) || Directory.Exists(f)) ok.Add(f);
                else AppendLog("找不到項目：" + f);
            }
            if (ok.Count == 0) return;

            string blocked = Safe.BlockReason(ok.ToArray());
            if (blocked != null)
            {
                MessageBox.Show(this, blocked, "不准刪", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                return;
            }

            DialogResult r = MessageBox.Show(this, Report.ConfirmText(ok), "確認強制刪除",
                MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
            if (r != DialogResult.OK)
            {
                AppendLog("已取消。");
                return;
            }

            lblDrop.Text = "刪除中，請稍等...";
            lblDrop.Refresh();
            string[] arr = ok.ToArray();
            ThreadPool.QueueUserWorkItem(delegate
            {
                DeleteOutcome o = Deleter.DeleteAll(arr);
                this.BeginInvoke((MethodInvoker)delegate { Done(arr, o); });
            });
        }

        void Done(string[] arr, DeleteOutcome o)
        {
            List<string> l = new List<string>(arr);
            Report.WriteLog(l, o, AppDomain.CurrentDomain.BaseDirectory);
            string s = Report.Summary(o);
            AppendLog(s);
            lblDrop.Text = "把要刪除的檔案或資料夾\r\n直接拖到這個視窗\r\n\r\n永久刪除，不進資源回收筒";
            MessageBox.Show(this, s, "完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
        }

        void AppendLog(string s)
        {
            txtLog.AppendText("[" + DateTime.Now.ToString("HH:mm:ss") + "] " + s + "\r\n");
        }
    }

    static class Program
    {
        [STAThread]
        static int Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            bool auto = false;
            List<string> targets = new List<string>();
            foreach (string a in args)
            {
                if (a == "/y" || a == "--yes" || a == "-y") auto = true;
                else if (a.Length > 0) targets.Add(a);
            }

            if (targets.Count > 0)
            {
                List<string> ok = new List<string>();
                foreach (string t in targets)
                {
                    if (File.Exists(t) || Directory.Exists(t)) ok.Add(t);
                }
                if (ok.Count == 0)
                {
                    if (!auto) MessageBox.Show("找不到要刪除的項目。", "強制刪除", MessageBoxButtons.OK, MessageBoxIcon.Information);
                    return 3;
                }

                string blocked = Safe.BlockReason(ok.ToArray());
                if (blocked != null)
                {
                    if (!auto) MessageBox.Show(blocked, "不准刪", MessageBoxButtons.OK, MessageBoxIcon.Warning);
                    return 2;
                }

                if (!auto)
                {
                    DialogResult r = MessageBox.Show(Report.ConfirmText(ok), "確認強制刪除",
                        MessageBoxButtons.OKCancel, MessageBoxIcon.Warning, MessageBoxDefaultButton.Button2);
                    if (r != DialogResult.OK) return 0;
                }

                DeleteOutcome o = Deleter.DeleteAll(ok.ToArray());
                Report.WriteLog(ok, o, AppDomain.CurrentDomain.BaseDirectory);
                if (!auto) MessageBox.Show(Report.Summary(o), "完成", MessageBoxButtons.OK, MessageBoxIcon.Information);
                return o.Errors.Count == 0 ? 0 : 1;
            }

            Application.Run(new MainForm());
            return 0;
        }
    }
}
