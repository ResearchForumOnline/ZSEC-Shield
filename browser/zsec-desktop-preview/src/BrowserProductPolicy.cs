using System;
using System.Collections.Generic;
using System.Linq;

namespace TalkToAI.ZsecBrowserPreview
{
    // Session-only URL recovery. This cache is never serialized with history.
    internal sealed class BrowserClosedTabs
    {
        internal const int MaximumEntries = 10;
        private readonly List<string> urls = new List<string>();
        internal int Count { get { return urls.Count; } }
        internal void Clear() { urls.Clear(); }
        internal void Remember(string candidate, bool permitted)
        {
            if (!permitted) { Clear(); return; }
            Uri uri;
            if (!BrowserDataStore.TryNormalizeWebUrl(candidate, out uri) ||
                !String.IsNullOrEmpty(uri.UserInfo) ||
                BrowserRequestPolicy.HostMatchesDomain(uri.Host, "zsec.local")) return;
            urls.Add(uri.AbsoluteUri);
            if (urls.Count > MaximumEntries) urls.RemoveAt(0);
        }
        internal bool TryTake(bool permitted, out string url)
        {
            url = null;
            if (!permitted) { Clear(); return false; }
            if (urls.Count == 0) return false;
            int index = urls.Count - 1;
            url = urls[index]; urls.RemoveAt(index); return true;
        }
    }

    internal static class BrowserMediaPolicy
    {
        internal static bool TryGetPromptOrigin(string requestedUri, string topLevelUri, out string origin)
        {
            origin = null;
            string requester;
            string page;
            if (!BrowserPopupPolicy.TryNormalizeOrigin(requestedUri, out requester) ||
                !BrowserPopupPolicy.TryNormalizeOrigin(topLevelUri, out page) ||
                !String.Equals(requester, page, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }

            Uri uri = new Uri(page);
            if (BrowserRequestPolicy.HostMatchesDomain(uri.Host, "zsec.local")) return false;
            UriBuilder display = new UriBuilder(uri);
            display.Host = uri.IdnHost;
            origin = display.Uri.GetLeftPart(UriPartial.Authority);
            return true;
        }
    }

    internal sealed class BrowserSearchProvider
    {
        public string Key { get; private set; }
        public string Name { get; private set; }
        public string SearchTemplate { get; private set; }

        internal BrowserSearchProvider(string key, string name, string searchTemplate)
        {
            Key = key;
            Name = name;
            SearchTemplate = searchTemplate;
        }
    }

    internal static class BrowserSearchProviders
    {
        private static readonly BrowserSearchProvider[] Providers =
        {
            new BrowserSearchProvider("brave", "Brave Search", "https://search.brave.com/search?q={0}"),
            new BrowserSearchProvider("duckduckgo", "DuckDuckGo", "https://duckduckgo.com/?q={0}"),
            new BrowserSearchProvider("startpage", "Startpage", "https://www.startpage.com/sp/search?query={0}"),
            new BrowserSearchProvider("qwant", "Qwant", "https://www.qwant.com/?q={0}"),
            new BrowserSearchProvider("ecosia", "Ecosia", "https://www.ecosia.org/search?q={0}"),
            new BrowserSearchProvider("bing", "Microsoft Bing", "https://www.bing.com/search?q={0}"),
            new BrowserSearchProvider("google", "Google", "https://www.google.com/search?q={0}")
        };

        internal static IEnumerable<BrowserSearchProvider> All
        {
            get { return Providers; }
        }

        internal static string NormalizeKey(string candidate)
        {
            BrowserSearchProvider provider = Providers.FirstOrDefault(item =>
                String.Equals(item.Key, candidate, StringComparison.OrdinalIgnoreCase)
            );
            return provider == null ? "brave" : provider.Key;
        }

        internal static string DisplayName(string key)
        {
            string normalized = NormalizeKey(key);
            return Providers.First(item => item.Key == normalized).Name;
        }

        internal static bool TryBuildShortcut(string input, out string destination)
        {
            destination = null;
            if (String.IsNullOrEmpty(input) || input[0] != '@') return false;
            int separator = 1;
            while (separator < input.Length && !Char.IsWhiteSpace(input[separator])) separator++;
            if (separator == input.Length) return false;
            string key = input.Substring(1, separator - 1);
            BrowserSearchProvider provider = Providers.FirstOrDefault(item =>
                String.Equals(item.Key, key, StringComparison.OrdinalIgnoreCase));
            string query = input.Substring(separator).Trim();
            if (provider == null || query.Length == 0) return false;
            destination = BuildSearchUrl(provider.Key, query);
            return true;
        }

        internal static string BuildSearchUrl(string key, string query)
        {
            string normalized = NormalizeKey(key);
            BrowserSearchProvider provider = Providers.First(item => item.Key == normalized);
            return String.Format(
                System.Globalization.CultureInfo.InvariantCulture,
                provider.SearchTemplate,
                Uri.EscapeDataString(query ?? String.Empty)
            );
        }
    }

    // Kept in parity with zeroq-shields/src/login-compatibility.js. Only
    // functional resources receive tracker-list exceptions; strict guard remains.
    internal static class BrowserLoginCompatibility
    {
        private sealed class Group
        {
            internal string[] Sites, Hosts, CdnDomains;
            internal Group(string[] sites, string[] hosts, string[] cdn)
            { Sites = sites; Hosts = hosts; CdnDomains = cdn; }
        }
        private static readonly Group[] Groups =
        {
            new Group(new[] { "google.com" }, new[] { "google.com", "www.google.com", "accounts.google.com", "mail.google.com", "drive.google.com", "docs.google.com", "gemini.google.com", "myaccount.google.com", "apis.google.com", "www.googleapis.com", "oauth2.googleapis.com", "accounts.gstatic.com", "www.gstatic.com", "ssl.gstatic.com", "fonts.gstatic.com", "fonts.googleapis.com", "lh3.googleusercontent.com" }, new string[0]),
            new Group(new[] { "mail.google.com", "gmail.com" }, new[] { "mail.google.com", "gmail.com", "www.gmail.com", "accounts.google.com", "chat.google.com", "drive.google.com", "docs.google.com", "clients6.google.com", "accounts.gstatic.com", "www.gstatic.com", "ssl.gstatic.com", "fonts.gstatic.com", "fonts.googleapis.com", "www.googleapis.com", "mail-pa.googleapis.com", "chat-pa.googleapis.com", "notifications-pa.googleapis.com", "mail-attachment.googleusercontent.com", "lh3.googleusercontent.com" }, new string[0]),
            new Group(new[] { "chatgpt.com", "openai.com", "chat.openai.com" }, new[] { "chatgpt.com", "www.chatgpt.com", "chat.openai.com", "openai.com", "www.openai.com", "auth.openai.com", "auth0.openai.com", "platform.openai.com", "cdn.oaistatic.com", "challenges.cloudflare.com", "accounts.google.com", "appleid.apple.com", "login.live.com", "login.microsoftonline.com", "api.openai.com", "setup.auth.openai.com", "cdn.openaimerge.com", "cdn.workos.com", "forwarder.workos.com", "images.workoscdn.com", "setup.workos.com" }, new[] { "oaistatic.com", "oaiusercontent.com" }),
            new Group(new[] { "facebook.com", "instagram.com", "messenger.com" }, new[] { "facebook.com", "www.facebook.com", "m.facebook.com", "web.facebook.com", "www.messenger.com", "messenger.com", "instagram.com", "www.instagram.com", "graph.facebook.com", "connect.facebook.net" }, new[] { "fbcdn.net", "cdninstagram.com" }),
            new Group(new[] { "microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com" }, new[] { "www.microsoft.com", "account.microsoft.com", "login.microsoftonline.com", "login.live.com", "account.live.com", "outlook.live.com", "outlook.office.com", "www.office.com", "office.com", "aadcdn.msauth.net", "aadcdn.msftauth.net", "logincdn.msauth.net" }, new string[0]),
            new Group(new[] { "github.com" }, new[] { "github.com", "www.github.com", "api.github.com", "github.githubassets.com", "avatars.githubusercontent.com", "challenges.cloudflare.com" }, new string[0]),
            new Group(new[] { "apple.com", "icloud.com" }, new[] { "appleid.apple.com", "account.apple.com", "www.apple.com", "www.icloud.com", "icloud.com", "idmsa.apple.com", "appleid.cdn-apple.com" }, new string[0])
        };
        private static readonly string[] PreserveNavigationHosts =
        {
            "mail.google.com", "gmail.com", "www.gmail.com", "accounts.google.com",
            "chatgpt.com", "www.chatgpt.com", "chat.openai.com", "openai.com",
            "www.openai.com", "auth.openai.com", "auth0.openai.com",
            "setup.auth.openai.com", "platform.openai.com"
        };

        internal static bool PreservesNavigationQuery(string url)
        {
            Uri uri;
            return TrySecureUri(url, out uri) &&
                PreserveNavigationHosts.Contains(uri.Host, StringComparer.OrdinalIgnoreCase);
        }

        private static readonly string[] AuthHosts =
        {
            "accounts.google.com", "auth.openai.com", "auth0.openai.com",
            "appleid.apple.com", "idmsa.apple.com", "login.live.com",
            "login.microsoftonline.com", "github.com", "www.facebook.com"
        };
        private static bool TrySecureUri(string candidate, out Uri value)
        {
            value = null;
            string origin;
            Uri parsed;
            if (!BrowserPopupPolicy.TryNormalizeOrigin(candidate, out origin) ||
                !Uri.TryCreate(candidate, UriKind.Absolute, out parsed) ||
                parsed.Port != 443) return false;
            value = parsed;
            return true;
        }
        internal static bool IsFunctionalResource(string topLevelUrl, string requestUrl)
        {
            Uri top, request;
            if (!TrySecureUri(topLevelUrl, out top) || !TrySecureUri(requestUrl, out request) ||
                BrowserRequestPolicy.IsYoutubeSite(top.Host)) return false;
            return Groups.Any(group => group.Sites.Any(site =>
                BrowserRequestPolicy.HostMatchesDomain(top.Host, site)) &&
                (group.Hosts.Contains(request.Host, StringComparer.OrdinalIgnoreCase) ||
                group.CdnDomains.Any(cdn => BrowserRequestPolicy.HostMatchesDomain(request.Host, cdn))));
        }
        internal static bool IsLoginPopup(string openerUrl, string requestedUrl)
        {
            Uri opener, target;
            if (!TrySecureUri(openerUrl, out opener) || !TrySecureUri(requestedUrl, out target) ||
                BrowserRequestPolicy.IsYoutubeSite(opener.Host)) return false;
            Group source = Groups.FirstOrDefault(group => group.Hosts.Contains(
                opener.Host, StringComparer.OrdinalIgnoreCase) && group.Sites.Any(site =>
                BrowserRequestPolicy.HostMatchesDomain(opener.Host, site)));
            if (source == null) return false;
            return AuthHosts.Contains(target.Host, StringComparer.OrdinalIgnoreCase) ||
                source.Hosts.Contains(target.Host, StringComparer.OrdinalIgnoreCase) &&
                source.Sites.Any(site => BrowserRequestPolicy.HostMatchesDomain(target.Host, site));
        }
    }

    internal static class BrowserGmailRecovery
    {
        // Track interaction only in this document. The host receives a boolean, never the
        // banner contents, typed text or mail data.
        internal const string InstallObserver = @"
(() => {
  if (window !== window.top || location.origin !== 'https://mail.google.com' ||
      !location.pathname.startsWith('/mail/')) return;
  let interacted = false;
  for (const name of ['pointerdown', 'keydown', 'beforeinput', 'drop']) {
    addEventListener(name, event => { if (event.isTrusted) interacted = true; },
      { capture: true, passive: true });
  }
  const visible = element => element.getClientRects().length > 0 &&
    getComputedStyle(element).visibility === 'visible' && !element.closest('[aria-hidden=true]');
  Object.defineProperty(window, '__zsecGmailCanRetry', {
    value: () => {
      if (interacted || !navigator.onLine || (location.hash && location.hash !== '#inbox')) return false;
      if (Array.from(document.querySelectorAll('[contenteditable=true]')).some(visible)) return false;
      const banners = document.querySelectorAll('#nt_0, #nt_1, [role=alert], [aria-live=assertive], .b8 .vh');
      return Array.from(banners).slice(0, 40).some(element => visible(element) &&
        /^not connected\b/i.test((element.textContent || '').trimStart().slice(0, 60)));
    }
  });
})();";

        internal const string Check = "window.__zsecGmailCanRetry?.() === true";
    }

    internal static class BrowserRequestPolicy
    {
        private static readonly string[] YoutubeAdHosts =
        {
            "ad.doubleclick.net",
            "googleads.g.doubleclick.net",
            "pubads.g.doubleclick.net",
            "securepubads.g.doubleclick.net",
            "static.doubleclick.net",
            "survey.g.doubleclick.net",
            "googleadservices.com",
            "www.googleadservices.com"
        };

        private static readonly string[] YoutubeAdPathPrefixes =
        {
            "/pagead/",
            "/youtubei/v1/player/ad_break",
            "/get_midroll_",
            "/api/stats/ads",
            "/ptracking",
            "/pagead/conversion"
        };

        internal static string[] StandardRequestFilters(IEnumerable<string> trackerDomains)
        {
            // WebView2 matches the entire URI. Broad host substrings cover subdomains,
            // explicit ports and trailing dots. The handler still verifies the URI host.
            return trackerDomains.Concat(YoutubeAdHosts)
                .Concat(new[] { "youtube.com", "youtube-nocookie.com", "native-policy-probe.invalid" })
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .Select(host => "*://*" + host + "*").ToArray();
        }

        internal static bool IsGmailInbox(Uri uri)
        {
            return uri != null && uri.Scheme == Uri.UriSchemeHttps && uri.IsDefaultPort &&
                String.IsNullOrEmpty(uri.UserInfo) && uri.IdnHost == "mail.google.com" &&
                uri.AbsolutePath.StartsWith("/mail/", StringComparison.Ordinal);
        }

        internal static bool IsYoutubeSite(string host)
        {
            return HostMatchesDomain(host, "youtube.com") ||
                HostMatchesDomain(host, "youtube-nocookie.com");
        }

        internal static bool IsYoutubeAdRequest(string topLevelUrl, string requestUrl)
        {
            Uri topLevel;
            Uri request;
            if (!TryWebUri(topLevelUrl, out topLevel) || !TryWebUri(requestUrl, out request))
            {
                return false;
            }
            if (!IsYoutubeSite(topLevel.Host)) return false;
            if (YoutubeAdHosts.Any(host => HostMatchesDomain(request.Host, host))) return true;
            if (!IsYoutubeSite(request.Host)) return false;
            string path = request.AbsolutePath;
            return YoutubeAdPathPrefixes.Any(prefix =>
                path.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)
            );
        }

        internal static bool IsReviewedThirdPartyTracker(
            string topLevelUrl,
            string requestUrl,
            IEnumerable<string> reviewedDomains,
            bool loginCompatibility = true,
            bool allowYoutubePlayback = false
        )
        {
            Uri topLevel;
            Uri request;
            if (!TryWebUri(topLevelUrl, out topLevel) || !TryWebUri(requestUrl, out request))
            {
                return false;
            }
            if (IsSameSite(topLevel.Host, request.Host)) return false;
            if (allowYoutubePlayback && topLevel.Scheme == Uri.UriSchemeHttps && topLevel.IsDefaultPort &&
                String.IsNullOrEmpty(topLevel.UserInfo) && IsYoutubeSite(topLevel.Host) &&
                request.Scheme == Uri.UriSchemeHttps) return false;
            if (loginCompatibility && BrowserLoginCompatibility.IsFunctionalResource(topLevelUrl, requestUrl)) return false;
            return reviewedDomains != null && reviewedDomains.Any(domain =>
                HostMatchesDomain(request.Host, domain)
            );
        }

        internal static bool HostMatchesDomain(string host, string domain)
        {
            string normalizedHost = (host ?? String.Empty).Trim().TrimEnd('.').ToLowerInvariant();
            string normalizedDomain = (domain ?? String.Empty).Trim().Trim('.').ToLowerInvariant();
            if (normalizedHost.Length == 0 || normalizedDomain.Length == 0) return false;
            return normalizedHost == normalizedDomain ||
                normalizedHost.EndsWith("." + normalizedDomain, StringComparison.Ordinal);
        }

        private static bool IsSameSite(string first, string second)
        {
            string a = (first ?? String.Empty).TrimEnd('.').ToLowerInvariant();
            string b = (second ?? String.Empty).TrimEnd('.').ToLowerInvariant();
            return a == b || a.EndsWith("." + b, StringComparison.Ordinal) ||
                b.EndsWith("." + a, StringComparison.Ordinal);
        }

        private static bool TryWebUri(string candidate, out Uri uri)
        {
            uri = null;
            Uri parsed;
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out parsed)) return false;
            if (parsed.Scheme != Uri.UriSchemeHttps && parsed.Scheme != Uri.UriSchemeHttp)
            {
                return false;
            }
            if (String.IsNullOrWhiteSpace(parsed.Host)) return false;
            uri = parsed;
            return true;
        }
    }
}
