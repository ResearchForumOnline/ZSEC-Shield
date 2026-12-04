using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Web;
using System.Web.Script.Serialization;

namespace TalkToAI.ZsecBrowserPreview
{
    internal sealed class BrowserBookmark
    {
        public string Title { get; set; }
        public string Url { get; set; }
        public string CreatedAtUtc { get; set; }
    }

    internal sealed class BrowserHistoryEntry
    {
        public string Title { get; set; }
        public string Url { get; set; }
        public string VisitedAtUtc { get; set; }
        public int TypedCount { get; set; }
    }

    internal sealed class BrowserAddressSuggestion
    {
        internal string Url { get; private set; }
        internal string DisplayUrl { get; private set; }
        internal string Title { get; private set; }
        internal int TypedCount { get; private set; }
        internal bool Bookmarked { get; private set; }

        internal BrowserAddressSuggestion(Uri uri, string title, int typedCount, bool bookmarked)
        {
            Url = uri.AbsoluteUri;
            DisplayUrl = uri.Authority + (uri.AbsolutePath == "/" ? String.Empty : uri.AbsolutePath);
            if (uri.Scheme == Uri.UriSchemeHttp) DisplayUrl = "http://" + DisplayUrl;
            Title = String.IsNullOrWhiteSpace(title) ? uri.Host : title;
            TypedCount = typedCount;
            Bookmarked = bookmarked;
        }

        public override string ToString()
        {
            string label = Bookmarked ? "Bookmark  " : String.Empty;
            return label + DisplayUrl + "  \u2014  " + Title;
        }
    }

    internal sealed class BrowserSettings
    {
        public string StartupMode { get; set; }
        public string CustomStartupUrl { get; set; }
        public bool RecordHistory { get; set; }
        public bool ClearHistoryOnExit { get; set; }
        public bool ShowBookmarksBar { get; set; }
        public bool MinimizeToTray { get; set; }
        public bool CloseToTray { get; set; }
        public bool AskDownloadLocation { get; set; }
        public string DownloadDirectory { get; set; }
        public bool NativeStrictMode { get; set; }
        public bool BlockYoutubeAds { get; set; }
        public string SearchEngine { get; set; }
        public bool PasswordSaveEnabled { get; set; }
        public bool PasswordAutofillEnabled { get; set; }
        public List<string> PasswordNeverSaveOrigins { get; set; }
        public List<string> PopupAllowedOrigins { get; set; }
        public string Theme { get; set; }
        public string AccentColor { get; set; }

        internal static BrowserSettings CreateDefault()
        {
            return new BrowserSettings
            {
                StartupMode = "restore",
                CustomStartupUrl = "https://talktoai.org/zero-browser/",
                RecordHistory = true,
                ClearHistoryOnExit = false,
                ShowBookmarksBar = true,
                MinimizeToTray = true,
                CloseToTray = true,
                AskDownloadLocation = true,
                DownloadDirectory = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    "Downloads"
                ),
                NativeStrictMode = false,
                BlockYoutubeAds = true,
                SearchEngine = "brave",
                PasswordSaveEnabled = false,
                PasswordAutofillEnabled = false,
                PasswordNeverSaveOrigins = new List<string>(),
                PopupAllowedOrigins = new List<string>(),
                Theme = "soft_dark",
                AccentColor = "teal"
            };
        }

        internal BrowserSettings Copy()
        {
            return new BrowserSettings
            {
                StartupMode = StartupMode,
                CustomStartupUrl = CustomStartupUrl,
                RecordHistory = RecordHistory,
                ClearHistoryOnExit = ClearHistoryOnExit,
                ShowBookmarksBar = ShowBookmarksBar,
                MinimizeToTray = MinimizeToTray,
                CloseToTray = CloseToTray,
                AskDownloadLocation = AskDownloadLocation,
                DownloadDirectory = DownloadDirectory,
                NativeStrictMode = NativeStrictMode,
                BlockYoutubeAds = BlockYoutubeAds,
                SearchEngine = SearchEngine,
                PasswordSaveEnabled = PasswordSaveEnabled,
                PasswordAutofillEnabled = PasswordAutofillEnabled,
                PasswordNeverSaveOrigins = new List<string>(
                    PasswordNeverSaveOrigins ?? new List<string>()
                ),
                PopupAllowedOrigins = new List<string>(
                    PopupAllowedOrigins ?? new List<string>()
                ),
                Theme = Theme,
                AccentColor = AccentColor
            };
        }
    }

    internal sealed class BrowserPopupDecision
    {
        public bool Allowed { get; set; }
        public string Reason { get; set; }
        public string OpenerOrigin { get; set; }
    }

    internal static class BrowserPopupPolicy
    {
        internal const int MaximumAllowedOrigins = 100;
        internal const int MaximumPopupUriLength = 4096;
        private const int MaximumOriginInputLength = 32768;

        internal static BrowserPopupDecision Evaluate(
            string requestedUri,
            string openerUri,
            bool webViewUserInitiated,
            IEnumerable<string> allowedOrigins,
            bool tabCapacityAvailable,
            bool popupBurstAvailable,
            bool highRiskMode = false
        )
        {
            string openerOrigin;
            TryNormalizeOrigin(openerUri, out openerOrigin);
            if (!tabCapacityAvailable)
                return Denied("tab_limit", openerOrigin);
            if (!IsSafePopupTarget(requestedUri))
                return Denied("unsafe_target", openerOrigin);
            if (!String.IsNullOrWhiteSpace(openerOrigin) &&
                NormalizeAllowedOrigins(allowedOrigins).Contains(
                    openerOrigin,
                    StringComparer.OrdinalIgnoreCase
                ))
            {
                if (!webViewUserInitiated)
                    return Denied("background_request", openerOrigin);
                if (!popupBurstAvailable)
                    return Denied("rate_limited", openerOrigin);
                return new BrowserPopupDecision
                {
                    Allowed = true,
                    Reason = "explicit_site_permission",
                    OpenerOrigin = openerOrigin
                };
            }
            if (!highRiskMode && BrowserLoginCompatibility.IsLoginPopup(openerUri, requestedUri))
            {
                if (!webViewUserInitiated) return Denied("background_request", openerOrigin);
                if (!popupBurstAvailable) return Denied("rate_limited", openerOrigin);
                return new BrowserPopupDecision
                {
                    Allowed = true, Reason = "builtin_login_compatibility",
                    OpenerOrigin = openerOrigin
                };
            }
            return Denied("page_new_window_denied", openerOrigin);
        }

        internal static List<string> NormalizeAllowedOrigins(IEnumerable<string> values)
        {
            List<string> result = new List<string>();
            foreach (string value in values ?? Enumerable.Empty<string>())
            {
                string origin;
                if (!TryNormalizeOrigin(value, out origin) || result.Contains(
                    origin,
                    StringComparer.OrdinalIgnoreCase
                )) continue;
                result.Add(origin);
                if (result.Count >= MaximumAllowedOrigins) break;
            }
            return result.OrderBy(value => value, StringComparer.OrdinalIgnoreCase).ToList();
        }

        internal static bool TryNormalizeOrigin(string candidate, out string origin)
        {
            origin = null;
            Uri parsed;
            if (String.IsNullOrWhiteSpace(candidate) ||
                candidate.Length > MaximumOriginInputLength ||
                !String.Equals(candidate, candidate.Trim(), StringComparison.Ordinal) ||
                candidate.Any(Char.IsControl) ||
                !Uri.TryCreate(candidate, UriKind.Absolute, out parsed) ||
                parsed.Scheme != Uri.UriSchemeHttps ||
                String.IsNullOrWhiteSpace(parsed.Host) || !String.IsNullOrEmpty(parsed.UserInfo))
                return false;
            origin = parsed.GetLeftPart(UriPartial.Authority);
            return true;
        }

        internal static bool IsOriginAllowed(IEnumerable<string> values, string candidate)
        {
            string origin;
            return TryNormalizeOrigin(candidate, out origin) &&
                NormalizeAllowedOrigins(values).Contains(origin, StringComparer.OrdinalIgnoreCase);
        }

        private static bool IsSafePopupTarget(string candidate)
        {
            if (String.IsNullOrWhiteSpace(candidate) ||
                candidate.Length > MaximumPopupUriLength ||
                candidate.Any(Char.IsControl)) return false;
            string ignored;
            return TryNormalizeOrigin(candidate, out ignored);
        }

        private static BrowserPopupDecision Denied(string reason, string openerOrigin)
        {
            return new BrowserPopupDecision
            {
                Allowed = false,
                Reason = reason,
                OpenerOrigin = openerOrigin
            };
        }
    }

    internal sealed class BrowserSession
    {
        internal const int MaximumTabs = 32;
        internal const string NewTabUrl = "https://newtab.zsec.local/index.html";

        public List<string> Tabs { get; set; }
        public int SelectedIndex { get; set; }

        internal static bool CanSave(BrowserSettings settings)
        {
            return settings.StartupMode == "restore" && settings.RecordHistory &&
                !settings.ClearHistoryOnExit && !settings.NativeStrictMode;
        }

        internal static BrowserSession Normalize(BrowserSession session)
        {
            if (session == null || session.Tabs == null) return null;
            var valid = new List<string>();
            int selected = 0;
            for (int i = 0; i < session.Tabs.Count && valid.Count < MaximumTabs; i++)
            {
                Uri uri;
                if (!BrowserDataStore.TryNormalizeWebUrl(session.Tabs[i], out uri) ||
                    !String.IsNullOrEmpty(uri.UserInfo)) continue;
                if (BrowserRequestPolicy.HostMatchesDomain(uri.Host, "zsec.local") &&
                    uri.AbsoluteUri != NewTabUrl) continue;
                if (i <= session.SelectedIndex) selected = valid.Count;
                valid.Add(uri.AbsoluteUri);
            }
            return valid.Count == 0 ? null : new BrowserSession { Tabs = valid, SelectedIndex = selected };
        }
    }

    internal sealed class BrowserProductData
    {
        public int SchemaVersion { get; set; }
        public List<BrowserBookmark> Bookmarks { get; set; }
        public List<BrowserHistoryEntry> History { get; set; }
        public BrowserSettings Settings { get; set; }
        public BrowserSession LastSession { get; set; }

        internal static BrowserProductData CreateDefault()
        {
            return new BrowserProductData
            {
                SchemaVersion = 6,
                Bookmarks = new List<BrowserBookmark>(),
                History = new List<BrowserHistoryEntry>(),
                Settings = BrowserSettings.CreateDefault()
            };
        }
    }

    internal sealed class BrowserDataStore
    {
        internal const int MaximumBookmarks = 1000;
        internal const int MaximumHistoryEntries = 5000;
        internal const int MaximumStateBytes = 4 * 1024 * 1024;
        internal const int MaximumImportBytes = 8 * 1024 * 1024;

        private static readonly Regex BookmarkAnchor = new Regex(
            "<a\\b[^>]*\\bhref\\s*=\\s*(?:\\\"(?<double>[^\\\"]*)\\\"|'(?<single>[^']*)')[^>]*>(?<title>.*?)</a>",
            RegexOptions.IgnoreCase | RegexOptions.Singleline | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(2)
        );
        private static readonly Regex HtmlTag = new Regex(
            @"<[^>]+>",
            RegexOptions.Singleline | RegexOptions.CultureInvariant,
            TimeSpan.FromSeconds(2)
        );

        private readonly string root;
        private readonly string statePath;
        private readonly JavaScriptSerializer serializer;

        internal BrowserDataStore(string productRoot)
        {
            if (String.IsNullOrWhiteSpace(productRoot))
            {
                throw new ArgumentException("A product data root is required.", "productRoot");
            }
            root = Path.GetFullPath(productRoot);
            statePath = Path.Combine(root, "browser-data.json");
            serializer = new JavaScriptSerializer();
            serializer.MaxJsonLength = MaximumStateBytes;
        }

        internal string StatePath
        {
            get { return statePath; }
        }

        internal BrowserProductData Load()
        {
            if (!Directory.Exists(root)) return BrowserProductData.CreateDefault();
            RejectReparseDirectory(root);
            if (!File.Exists(statePath)) return BrowserProductData.CreateDefault();
            FileInfo file = new FileInfo(statePath);
            if ((file.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("ZSEC refused a reparse-point browser data file.");
            }
            if (file.Length <= 0 || file.Length > MaximumStateBytes)
            {
                throw new InvalidDataException("The ZSEC browser data file has an invalid size.");
            }
            BrowserProductData data = serializer.Deserialize<BrowserProductData>(
                File.ReadAllText(statePath, Encoding.UTF8)
            );
            return Normalize(data);
        }

        internal void Save(BrowserProductData data)
        {
            BrowserProductData normalized = Normalize(data);
            EnsureRoot();
            string json = serializer.Serialize(normalized);
            byte[] bytes = new UTF8Encoding(false).GetBytes(json + Environment.NewLine);
            if (bytes.Length > MaximumStateBytes)
            {
                throw new InvalidOperationException("The ZSEC browser data file exceeds its safety bound.");
            }
            string temporary = statePath + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllBytes(temporary, bytes);
                if (File.Exists(statePath)) File.Replace(temporary, statePath, null);
                else File.Move(temporary, statePath);
            }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }

        internal bool AddBookmark(BrowserProductData data, string title, string url)
        {
            Uri parsed;
            if (!TryNormalizeWebUrl(url, out parsed)) return false;
            string normalizedUrl = parsed.AbsoluteUri;
            BrowserBookmark existing = data.Bookmarks.FirstOrDefault(item =>
                String.Equals(item.Url, normalizedUrl, StringComparison.Ordinal)
            );
            string safeTitle = NormalizeTitle(title, parsed.Host);
            if (existing != null)
            {
                existing.Title = safeTitle;
                Save(data);
                return false;
            }
            data.Bookmarks.Insert(0, new BrowserBookmark
            {
                Title = safeTitle,
                Url = normalizedUrl,
                CreatedAtUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
            });
            if (data.Bookmarks.Count > MaximumBookmarks)
            {
                data.Bookmarks.RemoveRange(MaximumBookmarks, data.Bookmarks.Count - MaximumBookmarks);
            }
            Save(data);
            return true;
        }

        internal bool RemoveBookmark(BrowserProductData data, string url)
        {
            Uri parsed;
            if (!TryNormalizeWebUrl(url, out parsed)) return false;
            int removed = data.Bookmarks.RemoveAll(item =>
                String.Equals(item.Url, parsed.AbsoluteUri, StringComparison.Ordinal)
            );
            if (removed > 0) Save(data);
            return removed > 0;
        }

        internal static IReadOnlyList<BrowserBookmark> SearchBookmarks(
            IEnumerable<BrowserBookmark> bookmarks,
            string query
        )
        {
            List<BrowserBookmark> source = (bookmarks ?? Enumerable.Empty<BrowserBookmark>())
                .Where(item => item != null)
                .ToList();
            string normalized = (query ?? String.Empty).Trim();
            if (normalized.Length == 0) return source;
            if (normalized.Length > 256) normalized = normalized.Substring(0, 256);
            string[] terms = normalized.Split(
                new[] { ' ', '\t', '\r', '\n' },
                StringSplitOptions.RemoveEmptyEntries
            );
            return source.Where(bookmark =>
            {
                string host = String.Empty;
                Uri parsed;
                if (TryNormalizeWebUrl(bookmark.Url, out parsed)) host = parsed.Host;
                string searchable = String.Join("\n", new[]
                {
                    bookmark.Title ?? String.Empty,
                    bookmark.Url ?? String.Empty,
                    host
                });
                return terms.All(term => searchable.IndexOf(
                    term,
                    StringComparison.OrdinalIgnoreCase
                ) >= 0);
            }).ToList();
        }

        internal void AddHistory(BrowserProductData data, string title, string url)
        {
            AddHistory(data, title, url, false);
        }

        internal void AddHistory(BrowserProductData data, string title, string url, bool typed)
        {
            AddHistory(data, title, url, typed ? url : null);
        }

        internal void AddHistory(BrowserProductData data, string title, string url, string typedUrl)
        {
            if (!data.Settings.RecordHistory) return;
            Uri visited;
            if (!TryNormalizeAddress(url, out visited)) return;
            Uri typed;
            if (!TryNormalizeAddress(typedUrl, out typed)) typed = null;
            bool typedVisit = typed != null &&
                String.Equals(visited.AbsoluteUri, typed.AbsoluteUri, StringComparison.Ordinal);
            UpsertHistory(data, title, visited, typedVisit);
            if (typed != null && !typedVisit) UpsertHistory(data, title, typed, true);
            if (data.History.Count > MaximumHistoryEntries)
            {
                data.History.RemoveRange(
                    MaximumHistoryEntries,
                    data.History.Count - MaximumHistoryEntries
                );
            }
            Save(data);
        }

        private static void UpsertHistory(BrowserProductData data, string title, Uri uri, bool typed)
        {
            BrowserHistoryEntry existing = data.History.FirstOrDefault(item =>
                item != null && String.Equals(item.Url, uri.AbsoluteUri, StringComparison.Ordinal)
            );
            int typedCount = existing == null ? 0 : Math.Max(0, existing.TypedCount);
            if (typed && typedCount < Int32.MaxValue) typedCount++;
            if (existing != null) data.History.Remove(existing);
            data.History.Insert(0, new BrowserHistoryEntry
            {
                Title = NormalizeTitle(title, uri.Host),
                Url = uri.AbsoluteUri,
                VisitedAtUtc = DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ"),
                TypedCount = typedCount
            });
        }

        internal void ClearHistory(BrowserProductData data)
        {
            data.History.Clear();
            data.LastSession = null;
            Save(data);
        }

        internal IReadOnlyList<BrowserAddressSuggestion> GetAddressSuggestions(
            BrowserProductData data,
            string input,
            int maximum
        )
        {
            if (data == null || maximum <= 0) return new List<BrowserAddressSuggestion>();
            string term = (input ?? String.Empty).Trim();
            HashSet<string> bookmarkUrls = new HashSet<string>(
                data.Bookmarks.Where(item => item != null).Select(item => item.Url), StringComparer.Ordinal
            );
            IEnumerable<BrowserAddressSuggestion> history = data.Settings.RecordHistory
                ? data.History.Where(item => item != null).Select(item => MakeAddressSuggestion(
                    item.Url, item.Title, item.TypedCount, bookmarkUrls.Contains(item.Url)
                ))
                : Enumerable.Empty<BrowserAddressSuggestion>();
            return history.Concat(data.Bookmarks.Where(item => item != null).Select(item =>
                    MakeAddressSuggestion(item.Url, item.Title, 0, true)))
                .Where(item => item != null)
                .Select(item => new { Item = item, Rank = AddressMatchRank(item, term) })
                .Where(match => match.Rank >= 0)
                .OrderBy(match => match.Rank)
                .ThenByDescending(match => match.Item.TypedCount)
                .ThenByDescending(match => match.Item.Bookmarked)
                .GroupBy(match => match.Item.Url, StringComparer.Ordinal)
                .Take(maximum)
                .Select(group => group.First().Item)
                .ToList();
        }

        private static BrowserAddressSuggestion MakeAddressSuggestion(
            string url, string title, int typedCount, bool bookmarked
        )
        {
            Uri uri;
            return TryNormalizeAddress(url, out uri)
                ? new BrowserAddressSuggestion(uri, title, typedCount, bookmarked)
                : null;
        }

        internal static bool TryNormalizeAddress(string url, out Uri uri)
        {
            return TryNormalizeWebUrl(url, out uri) && String.IsNullOrEmpty(uri.UserInfo) &&
                !BrowserRequestPolicy.HostMatchesDomain(uri.Host, "zsec.local");
        }

        internal int ImportBookmarksHtml(BrowserProductData data, string path)
        {
            return ImportMigrationData(data, ReadBookmarkHtml(path)).Bookmarks;
        }

        internal static List<BrowserMigrationItem> ReadBookmarkHtml(string path)
        {
            FileInfo file = GetRegularBoundedFile(path, MaximumImportBytes);
            var items = new List<BrowserMigrationItem>();
            try
            {
                string html = File.ReadAllText(file.FullName, Encoding.UTF8);
                foreach (Match match in BookmarkAnchor.Matches(html))
                {
                    string candidate = match.Groups["double"].Success
                        ? match.Groups["double"].Value : match.Groups["single"].Value;
                    items.Add(new BrowserMigrationItem
                    {
                        Kind = "bookmark",
                        Url = HttpUtility.HtmlDecode(candidate),
                        Title = HttpUtility.HtmlDecode(HtmlTag.Replace(match.Groups["title"].Value, String.Empty))
                    });
                    if (items.Count >= BrowserMigrationPolicy.MaximumCandidates) break;
                }
            }
            catch (RegexMatchTimeoutException exception)
            {
                throw new InvalidDataException("The bookmark HTML took too long to parse safely.", exception);
            }
            return items;
        }

        internal BrowserMigrationResult ImportMigrationData(BrowserProductData data,
            IEnumerable<BrowserMigrationItem> items)
        {
            var oldBookmarks = data.Bookmarks;
            var oldHistory = data.History;
            var bookmarks = new List<BrowserBookmark>(oldBookmarks);
            var history = new List<BrowserHistoryEntry>(oldHistory);
            var bookmarkUrls = new HashSet<string>(bookmarks.Select(item => item.Url), StringComparer.Ordinal);
            var historyUrls = new HashSet<string>(history.Select(item => item.Url), StringComparer.Ordinal);
            foreach (BrowserMigrationItem item in items)
            {
                Uri uri;
                if (!TryNormalizeAddress(item.Url, out uri)) continue;
                string title = NormalizeTitle(item.Title, uri.Host);
                if (item.Kind == "bookmark" && bookmarks.Count < MaximumBookmarks && bookmarkUrls.Add(uri.AbsoluteUri))
                {
                    bookmarks.Add(new BrowserBookmark
                    {
                        Title = title, Url = uri.AbsoluteUri, CreatedAtUtc = NormalizeTimestamp(item.TimestampUtc)
                    });
                }
                else if (item.Kind == "history" && data.Settings.RecordHistory && !data.Settings.NativeStrictMode &&
                    history.Count < MaximumHistoryEntries && historyUrls.Add(uri.AbsoluteUri))
                {
                    history.Add(new BrowserHistoryEntry
                    {
                        Title = title, Url = uri.AbsoluteUri, VisitedAtUtc = NormalizeTimestamp(item.TimestampUtc)
                    });
                }
            }
            int addedBookmarks = bookmarks.Count - oldBookmarks.Count;
            int addedHistory = history.Count - oldHistory.Count;
            if (addedBookmarks == 0 && addedHistory == 0) return new BrowserMigrationResult(0, 0);
            data.Bookmarks = bookmarks;
            data.History = history.OrderByDescending(item => item.VisitedAtUtc, StringComparer.Ordinal).ToList();
            try { Save(data); }
            catch
            {
                data.Bookmarks = oldBookmarks;
                data.History = oldHistory;
                throw;
            }
            return new BrowserMigrationResult(addedBookmarks, addedHistory);
        }

        internal void ExportBookmarksHtml(BrowserProductData data, string path)
        {
            string fullPath = Path.GetFullPath(path);
            string parent = Path.GetDirectoryName(fullPath);
            if (String.IsNullOrWhiteSpace(parent) || !Directory.Exists(parent))
            {
                throw new DirectoryNotFoundException("The bookmark export directory does not exist.");
            }
            StringBuilder output = new StringBuilder();
            output.AppendLine("<!DOCTYPE NETSCAPE-Bookmark-file-1>");
            output.AppendLine("<meta charset=\"UTF-8\">");
            output.AppendLine("<title>ZSEC Browser Bookmarks</title>");
            output.AppendLine("<h1>ZSEC Browser Bookmarks</h1>");
            output.AppendLine("<dl><p>");
            foreach (BrowserBookmark bookmark in data.Bookmarks)
            {
                Uri parsed;
                if (!TryNormalizeWebUrl(bookmark.Url, out parsed)) continue;
                output.Append("  <dt><a href=\"");
                output.Append(HttpUtility.HtmlAttributeEncode(parsed.AbsoluteUri));
                output.Append("\">");
                output.Append(HttpUtility.HtmlEncode(NormalizeTitle(bookmark.Title, parsed.Host)));
                output.AppendLine("</a>");
            }
            output.AppendLine("</dl><p>");
            string temporary = fullPath + ".tmp-" + Guid.NewGuid().ToString("N");
            try
            {
                File.WriteAllText(temporary, output.ToString(), new UTF8Encoding(false));
                if (File.Exists(fullPath)) File.Replace(temporary, fullPath, null);
                else File.Move(temporary, fullPath);
            }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }

        internal static bool TryNormalizeWebUrl(string candidate, out Uri parsed)
        {
            parsed = null;
            if (String.IsNullOrWhiteSpace(candidate) || candidate.Length > 4096) return false;
            Uri value;
            if (!Uri.TryCreate(candidate.Trim(), UriKind.Absolute, out value)) return false;
            if (value.Scheme != Uri.UriSchemeHttps && value.Scheme != Uri.UriSchemeHttp) return false;
            if (String.IsNullOrWhiteSpace(value.Host)) return false;
            parsed = value;
            return true;
        }

        private BrowserProductData Normalize(BrowserProductData data)
        {
            if (data == null) data = BrowserProductData.CreateDefault();
            bool restoreYoutubeDefault = data.SchemaVersion < 2 || data.SchemaVersion == 5;
            bool upgradeSessionDefaults = data.SchemaVersion < 4;
            data.SchemaVersion = 6;
            if (data.Settings == null) data.Settings = BrowserSettings.CreateDefault();
            else if (restoreYoutubeDefault) data.Settings.BlockYoutubeAds = true;
            if (upgradeSessionDefaults)
            {
                data.Settings.CloseToTray = true;
                if (data.Settings.StartupMode == "home") data.Settings.StartupMode = "restore";
            }
            NormalizeSettings(data.Settings);
            data.LastSession = BrowserSession.CanSave(data.Settings) ? BrowserSession.Normalize(data.LastSession) : null;
            if (data.Bookmarks == null) data.Bookmarks = new List<BrowserBookmark>();
            if (data.History == null) data.History = new List<BrowserHistoryEntry>();

            data.Bookmarks = data.Bookmarks
                .Where(item => item != null)
                .Select(NormalizeBookmark)
                .Where(item => item != null)
                .GroupBy(item => item.Url, StringComparer.Ordinal)
                .Select(group => group.First())
                .Take(MaximumBookmarks)
                .ToList();
            data.History = data.History
                .Where(item => item != null)
                .Select(NormalizeHistory)
                .Where(item => item != null)
                .Take(MaximumHistoryEntries)
                .ToList();
            return data;
        }

        private static BrowserBookmark NormalizeBookmark(BrowserBookmark item)
        {
            Uri parsed;
            if (!TryNormalizeWebUrl(item.Url, out parsed)) return null;
            return new BrowserBookmark
            {
                Title = NormalizeTitle(item.Title, parsed.Host),
                Url = parsed.AbsoluteUri,
                CreatedAtUtc = NormalizeTimestamp(item.CreatedAtUtc)
            };
        }

        private static BrowserHistoryEntry NormalizeHistory(BrowserHistoryEntry item)
        {
            Uri parsed;
            if (!TryNormalizeAddress(item.Url, out parsed)) return null;
            return new BrowserHistoryEntry
            {
                Title = NormalizeTitle(item.Title, parsed.Host),
                Url = parsed.AbsoluteUri,
                VisitedAtUtc = NormalizeTimestamp(item.VisitedAtUtc),
                TypedCount = Math.Max(0, item.TypedCount)
            };
        }

        private static void NormalizeSettings(BrowserSettings settings)
        {
            string mode = (settings.StartupMode ?? String.Empty).Trim().ToLowerInvariant();
            if (mode != "home" && mode != "new_tab" && mode != "custom" && mode != "restore") mode = "restore";
            settings.StartupMode = mode;
            Uri custom;
            if (!TryNormalizeWebUrl(settings.CustomStartupUrl, out custom) ||
                custom.Scheme != Uri.UriSchemeHttps)
            {
                settings.CustomStartupUrl = "https://talktoai.org/zero-browser/";
            }
            else
            {
                settings.CustomStartupUrl = custom.AbsoluteUri;
            }
            string downloads = settings.DownloadDirectory;
            if (String.IsNullOrWhiteSpace(downloads) || downloads.IndexOf('"') >= 0)
            {
                downloads = Path.Combine(
                    Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
                    "Downloads"
                );
            }
            settings.DownloadDirectory = Path.GetFullPath(downloads);
            settings.SearchEngine = BrowserSearchProviders.NormalizeKey(settings.SearchEngine);
            settings.Theme = BrowserThemePalette.NormalizeTheme(settings.Theme);
            settings.AccentColor = BrowserThemePalette.NormalizeAccent(settings.AccentColor);
            settings.PasswordNeverSaveOrigins =
                BrowserCredentialWorkflowPolicy.NormalizeNeverSaveOrigins(
                    settings.PasswordNeverSaveOrigins
                );
            settings.PopupAllowedOrigins = BrowserPopupPolicy.NormalizeAllowedOrigins(
                settings.PopupAllowedOrigins
            );
        }

        private static int AddressMatchRank(BrowserAddressSuggestion item, string term)
        {
            const StringComparison comparison = StringComparison.OrdinalIgnoreCase;
            if (term.Length == 0 || item.Url.StartsWith(term, comparison) ||
                item.DisplayUrl.StartsWith(term, comparison)) return 0;
            if (item.DisplayUrl.StartsWith("www.", comparison) &&
                item.DisplayUrl.IndexOf(term, 4, comparison) == 4) return 0;
            if (item.DisplayUrl.IndexOf(term, comparison) >= 0) return 1;
            if (item.Title.IndexOf(term, comparison) >= 0) return 2;
            return -1;
        }

        private static string NormalizeTitle(string title, string fallback)
        {
            string value = String.IsNullOrWhiteSpace(title) ? fallback : title.Trim();
            value = value.Replace("\r", " ").Replace("\n", " ").Replace("\t", " ");
            while (value.Contains("  ")) value = value.Replace("  ", " ");
            if (value.Length > 240) value = value.Substring(0, 240);
            return value;
        }

        private static string NormalizeTimestamp(string value)
        {
            DateTimeOffset parsed;
            return DateTimeOffset.TryParse(value, out parsed)
                ? parsed.ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
                : DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ");
        }

        private static FileInfo GetRegularBoundedFile(string path, int maximumBytes)
        {
            FileInfo file = new FileInfo(Path.GetFullPath(path));
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("ZSEC requires a regular import file.");
            }
            if (file.Length <= 0 || file.Length > maximumBytes)
            {
                throw new InvalidDataException("The import file has an invalid size.");
            }
            return file;
        }

        private void EnsureRoot()
        {
            Directory.CreateDirectory(root);
            RejectReparseDirectory(root);
        }

        private static void RejectReparseDirectory(string path)
        {
            DirectoryInfo directory = new DirectoryInfo(path);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("ZSEC refused a reparse-point browser data root.");
            }
        }
    }

    internal sealed class BrowserRuntimeSnapshot
    {
        internal string RuntimeVersion { get; set; }
        internal bool ShieldsExtensionLoaded { get; set; }
        internal bool DnrProbePassed { get; set; }
        internal string TrackingPrevention { get; set; }
        internal bool RuntimeUpdateAvailable { get; set; }
    }

    internal static class BrowserToolbarLayout
    {
        internal const int CompactToolbarWidth = 1120;
        internal const int StandardMinimumAddressWidth = 280;
        internal const int CompactMinimumAddressWidth = 180;

        internal static string NativeGuardLabel(bool strict, int toolbarWidth)
        {
            string mode = strict ? "Strict" : "Standard";
            return toolbarWidth < CompactToolbarWidth
                ? "Guard: " + mode
                : "Native guard: " + mode;
        }

        internal static int AddressWidth(int toolbarWidth, int fixedItemWidth)
        {
            int minimum = toolbarWidth < CompactToolbarWidth
                ? CompactMinimumAddressWidth
                : StandardMinimumAddressWidth;
            return Math.Max(minimum, toolbarWidth - Math.Max(0, fixedItemWidth));
        }
    }
}
