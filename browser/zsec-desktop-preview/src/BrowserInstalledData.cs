using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

namespace TalkToAI.ZsecBrowserPreview
{
    // Only allow-listed queries against a closed browser's local history/bookmark database.
    // The source is held open without write/delete sharing while SQLite reads it.
    internal static class BrowserInstalledData
    {
        private const string RecentHistoryLimit = "600";
        private const long MaximumDatabaseBytes = 512L * 1024 * 1024;
        private const int OpenReadOnly = 0x00000001;
        private const int OpenUri = 0x00000040;
        private const int Row = 100;
        private const int Done = 101;
        private const long ChromiumUnixOffset = 11644473600000000L;

        private const string ChromiumHistory =
            "SELECT url, substr(title,1,240), last_visit_time FROM urls " +
            "WHERE hidden=0 AND visit_count>0 AND last_visit_time>0 AND length(url)<=4096 " +
            "ORDER BY last_visit_time DESC, id DESC LIMIT " + RecentHistoryLimit;
        private const string FirefoxHistory =
            "SELECT url, substr(title,1,240), last_visit_date FROM moz_places " +
            "WHERE hidden=0 AND visit_count>0 AND last_visit_date>0 AND length(url)<=4096 " +
            "ORDER BY last_visit_date DESC, id DESC LIMIT " + RecentHistoryLimit;
        private const string FirefoxBookmarks =
            "SELECT p.url, substr(COALESCE(NULLIF(b.title,''),p.title),1,240), b.dateAdded " +
            "FROM moz_bookmarks b JOIN moz_places p ON p.id=b.fk " +
            "WHERE b.type=1 AND length(p.url)<=4096 ORDER BY b.parent,b.position LIMIT 2000";

        internal static List<BrowserMigrationItem> Read(string path, bool firefox, bool bookmarks)
        {
            var file = new FileInfo(path);
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0 ||
                file.Length == 0 || file.Length > MaximumDatabaseBytes)
                throw new InvalidDataException("The browser database is unavailable or outside the size limit.");

            using (var lease = new FileStream(file.FullName, FileMode.Open, FileAccess.Read, FileShare.Read))
            {
                if (HasPendingWrites(file.FullName + "-wal") || HasPendingWrites(file.FullName + "-journal"))
                    throw new IOException("Close the source browser completely so its pending writes can finish.");

                string uri = new Uri(file.FullName).AbsoluteUri + "?mode=ro&immutable=1";
                IntPtr database = IntPtr.Zero;
                IntPtr statement = IntPtr.Zero;
                var stopwatch = Stopwatch.StartNew();
                ProgressHandler stop = delegate { return stopwatch.ElapsedMilliseconds > 2000 ? 1 : 0; };
                try
                {
                    if (Open(Encoding.UTF8.GetBytes(uri + "\0"), out database, OpenReadOnly | OpenUri, IntPtr.Zero) != 0)
                        throw new InvalidDataException("Windows SQLite could not open the browser database.");
                    Progress(database, 1000, stop, IntPtr.Zero);
                    string query = bookmarks ? FirefoxBookmarks : firefox ? FirefoxHistory : ChromiumHistory;
                    if (Prepare(database, Encoding.UTF8.GetBytes(query + "\0"), -1, out statement, IntPtr.Zero) != 0)
                        throw new InvalidDataException("This browser database format could not be read.");

                    var items = new List<BrowserMigrationItem>();
                    int result;
                    while ((result = Step(statement)) == Row)
                    {
                        long micros = GetInteger(statement, 2);
                        if (!firefox && micros >= ChromiumUnixOffset) micros -= ChromiumUnixOffset;
                        items.Add(new BrowserMigrationItem
                        {
                            Kind = bookmarks ? "bookmark" : "history",
                            Url = ReadText(statement, 0),
                            Title = ReadText(statement, 1),
                            TimestampUtc = ToTimestamp(micros)
                        });
                    }
                    if (result != Done)
                        throw new InvalidDataException("The local browser database did not return a complete preview.");
                    return items;
                }
                finally
                {
                    if (statement != IntPtr.Zero) FinalizeStatement(statement);
                    if (database != IntPtr.Zero) Close(database);
                    GC.KeepAlive(stop);
                }
            }
        }

        private static bool HasPendingWrites(string path)
        {
            var sidecar = new FileInfo(path);
            return sidecar.Exists &&
                ((sidecar.Attributes & FileAttributes.ReparsePoint) != 0 || sidecar.Length > 0);
        }

        private static string ToTimestamp(long micros)
        {
            if (micros <= 0) return null;
            try { return DateTimeOffset.FromUnixTimeMilliseconds(micros / 1000).ToString("o"); }
            catch (ArgumentOutOfRangeException) { return null; }
        }

        private static string ReadText(IntPtr statement, int index)
        {
            IntPtr value = GetText(statement, index);
            int bytes = GetTextBytes(statement, index);
            return value == IntPtr.Zero || bytes > 8192 ? null : Marshal.PtrToStringUni(value, bytes / 2);
        }

        [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
        private delegate int ProgressHandler(IntPtr context);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_open_v2", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int Open(byte[] file, out IntPtr database, int flags, IntPtr vfs);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_progress_handler", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern void Progress(IntPtr database, int steps, ProgressHandler handler, IntPtr context);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_prepare_v2", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int Prepare(IntPtr database, byte[] sql, int bytes, out IntPtr statement, IntPtr tail);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_step", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int Step(IntPtr statement);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_column_text16", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern IntPtr GetText(IntPtr statement, int index);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_column_bytes16", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int GetTextBytes(IntPtr statement, int index);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_column_int64", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern long GetInteger(IntPtr statement, int index);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_finalize", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int FinalizeStatement(IntPtr statement);

        [DllImport("winsqlite3.dll", EntryPoint = "sqlite3_close", CallingConvention = CallingConvention.Cdecl)]
        [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
        private static extern int Close(IntPtr database);
    }
}
