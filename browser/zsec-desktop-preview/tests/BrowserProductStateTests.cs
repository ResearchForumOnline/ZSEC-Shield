using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using TalkToAI.ZsecBrowserPreview;

internal static class BrowserProductStateTests
{
    private static int assertions;

    private static void Assert(bool condition, string message)
    {
        assertions++;
        if (!condition) throw new InvalidOperationException(message);
    }

    public static int Main()
    {
        string parent = Path.Combine(
            Path.GetTempPath(),
            "zsec-browser-product-state-tests-" + Guid.NewGuid().ToString("N")
        );
        try
        {
            TestDefaultsAndRoundTrip(Path.Combine(parent, "roundtrip"));
            TestSessionRestore(Path.Combine(parent, "session"));
            TestBookmarksAndImportExport(Path.Combine(parent, "bookmarks"));
            TestBrowserMigration(Path.Combine(parent, "migration"));
            TestSignInMigrationPolicy();
            TestHistoryPolicyAndBounds(Path.Combine(parent, "history"));
            TestAddressSuggestionsAndSearch(Path.Combine(parent, "suggestions"));
            TestMicrophoneOrigins();
            TestNativeRequestPolicy();
            TestPasswordVault(Path.Combine(parent, "password-vault"));
            TestPasswordVaultTamperFailsClosed(Path.Combine(parent, "password-vault-tamper"));
            TestPasswordVaultUiPolicy();
            TestPasswordVaultKeyFailure(Path.Combine(parent, "password-vault-key-failure"));
            TestCredentialWorkflowPolicy(Path.Combine(parent, "credential-workflow"));
            TestCredentialCsvImport(Path.Combine(parent, "credential-import"));
            TestResponsiveToolbarLayout();
            TestLocalAutomationPolicy();
            TestPopupPolicy();
            TestClosedTabRecovery();
            Console.WriteLine("Browser product state tests passed: " + assertions.ToString());
            return 0;
        }
        catch (Exception exception)
        {
            Console.Error.WriteLine(exception.ToString());
            return 1;
        }
        finally
        {
            if (Directory.Exists(parent)) Directory.Delete(parent, true);
        }
    }

    private static void TestClosedTabRecovery()
    {
        BrowserClosedTabs closed = new BrowserClosedTabs();
        string url;
        Assert(!closed.TryTake(true, out url), "An empty recovery cache returned a URL.");
        foreach (string rejected in new[] { "file:///private.txt", "javascript:alert(1)", "https://user:pass@example.org/", "https://newtab.zsec.local/index.html", "https://shields.zsec.local/settings" })
            closed.Remember(rejected, true);
        Assert(closed.Count == 0, "A non-web, credential-bearing or internal URL entered recovery.");
        for (int index = 0; index < BrowserClosedTabs.MaximumEntries + 3; index++)
            closed.Remember("https://example.org/page/" + index.ToString(), true);
        Assert(closed.Count == BrowserClosedTabs.MaximumEntries, "Closed-tab recovery exceeded its session bound.");
        Assert(closed.TryTake(true, out url) && url == "https://example.org/page/12", "Recovery did not return the most recently closed tab first.");
        closed.Remember("https://example.org/", false);
        Assert(closed.Count == 0, "Disabled history/High-Risk recovery retained old URLs.");
        closed.Remember("https://example.org/new", true);
        Assert(!closed.TryTake(false, out url) && closed.Count == 0, "A privacy change did not erase recovery state.");
        closed.Remember("https://example.org/clear", true);closed.Clear();
        Assert(!closed.TryTake(true, out url), "Explicit history clearing retained recovery state.");
    }

    private static void TestSignInMigrationPolicy()
    {
        BrowserProductData data = BrowserProductData.CreateDefault();
        data.Bookmarks.Add(new BrowserBookmark { Title = "Example account", Url = "https://Example.com/login?token=no#x" });
        data.Bookmarks.Add(new BrowserBookmark { Title = "Duplicate", Url = "https://example.com/other" });
        data.Bookmarks.Add(new BrowserBookmark { Title = "HTTP", Url = "http://unsafe.example/login" });
        data.Bookmarks.Add(new BrowserBookmark { Title = "Credentials", Url = "https://user:pass@example.org/" });
        data.Bookmarks.Add(new BrowserBookmark { Title = "IP", Url = "https://127.0.0.1/login" });
        data.Bookmarks.Add(new BrowserBookmark { Title = "Local", Url = "https://host.internal/login" });
        data.Bookmarks.Add(new BrowserBookmark { Title = "Custom", Url = "zsec://settings" });
        data.History.Add(new BrowserHistoryEntry { Title = "History duplicate", Url = "https://example.com/a?q=1" });
        data.History.Add(new BrowserHistoryEntry { Title = "Valid", Url = "https://accounts.example.net:8443/path" });

        IList<BrowserSignInCandidate> items = BrowserSignInMigrationPolicy.DiscoverCandidates(data, false);
        Assert(items.Count == 2, "Sign-in discovery did not reject or deduplicate unsafe inputs.");
        BrowserSignInCandidate example = items.Single(item => item.Origin == "https://example.com");
        Assert(example.DisplayName == "Example account", "Safe sign-in display name was not retained.");
        Assert(example.Source.Contains("ZSEC bookmark") && example.Source.Contains("ZSEC history"),
            "Deduplicated sign-in sources were not retained.");
        Assert(items.Any(item => item.Origin == "https://accounts.example.net:8443"),
            "HTTPS origin normalization removed a legitimate explicit port.");

        BrowserProductData deceptiveTitle = BrowserProductData.CreateDefault();
        deceptiveTitle.Bookmarks.Add(new BrowserBookmark
            { Title = "Trusted\u202Egpj.exe", Url = "https://display.example/login" });
        BrowserSignInCandidate cleanedTitle = BrowserSignInMigrationPolicy
            .DiscoverCandidates(deceptiveTitle, false).Single();
        Assert(cleanedTitle.DisplayName == "Trustedgpj.exe",
            "Bidirectional formatting was retained in a sign-in display name.");

        string origin;
        Assert(!BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin("https://example.com/\u0001", out origin),
            "Control characters were accepted.");
        Assert(!BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin("https://[::1]/", out origin),
            "IPv6 loopback was accepted.");
        Assert(!BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin("https://192.168.1.2/login", out origin),
            "Private IP was accepted.");
        Assert(!BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin("https://printer/", out origin),
            "Single-label internal host was accepted.");
        Assert(!BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin("https://" + new string('a', 2050) + ".com", out origin),
            "Overlong origin was accepted.");
        Assert(BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin("https://example.org:443/path?q=1#fragment", out origin) &&
            origin == "https://example.org", "Default port or URL components were not normalized.");

        IList<BrowserSignInCandidate> catalog = BrowserSignInMigrationPolicy.DiscoverCandidates(null);
        Assert(catalog.Count > 0 && catalog.Count <= BrowserSignInMigrationPolicy.MaximumCandidateCount,
            "Reviewed catalog is absent or unbounded.");
        Assert(catalog.Any(item => item.Origin == "https://x.com") &&
            catalog.Any(item => item.Origin == "https://mail.google.com") &&
            catalog.Any(item => item.Origin == "https://outlook.live.com"),
            "Reviewed catalog is missing required account destinations.");
        Assert(BrowserSignInMigrationPolicy.FilterCandidates(catalog, "github reviewed").Count == 1,
            "Candidate search did not match display/source terms.");

        List<BrowserSignInCandidate> selection = new List<BrowserSignInCandidate>();
        for (int index = 0; index < 30; index++) selection.Add(new BrowserSignInCandidate
            { DisplayName = "Site " + index, Origin = "https://site" + index + ".example.com/path", Source = "ZSEC bookmark" });
        selection.Add(new BrowserSignInCandidate
            { DisplayName = "Injected", Origin = "http://unsafe.example", Source = "cookie" });
        IList<BrowserSignInCandidate> validated = BrowserSignInMigrationPolicy.ValidateSelection(selection);
        Assert(validated.Count == BrowserSignInMigrationPolicy.MaximumBatchSize,
            "Validated sign-in batch was not capped at 20.");
        Assert(validated.All(item => item.Origin.StartsWith("https://") && item.Origin.IndexOf('/', 8) < 0),
            "Validated selection retained a path or unsafe scheme.");

        BrowserProductData many = BrowserProductData.CreateDefault();
        for (int index = 0; index < 35; index++) many.Bookmarks.Add(new BrowserBookmark
            { Title = "Account " + index, Url = "https://account" + index + ".example.com/login" });
        Assert(BrowserSignInMigrationPolicy.DiscoverCandidates(many, false).Count == 35,
            "Discovery incorrectly applied the 20-item execution batch limit.");

        BrowserProductData saturated = BrowserProductData.CreateDefault();
        for (int index = 0; index < 1200; index++) saturated.Bookmarks.Add(new BrowserBookmark
            { Title = "A account " + index, Url = "https://a" + index + ".example.com/login" });
        IList<BrowserSignInCandidate> bounded = BrowserSignInMigrationPolicy.DiscoverCandidates(saturated, true);
        Assert(bounded.Count == BrowserSignInMigrationPolicy.MaximumCandidateCount,
            "Sign-in discovery was not capped at 500 candidates.");
        Assert(bounded.Any(item => item.Origin == "https://x.com") &&
            bounded.Any(item => item.Origin == "https://mail.google.com"),
            "Reviewed catalog entries disappeared from a saturated candidate set.");
        Assert(bounded.Count(item => item.Source == "ZSEC bookmark") ==
            BrowserSignInMigrationPolicy.MaximumCandidateCount - catalog.Count,
            "The bounded local input budget did not reserve catalog capacity.");
    }

    private static void TestLocalAutomationPolicy()
    {
        Assert(BrowserLocalAutomationPolicy.IsSupportedCommand("ping"), "Automation ping missing.");
        Assert(BrowserLocalAutomationPolicy.IsSupportedCommand("get_state"), "Automation state query missing.");
        Assert(!BrowserLocalAutomationPolicy.IsSupportedCommand("cookies"), "Sensitive automation command accepted.");
        Assert(!BrowserLocalAutomationPolicy.IsSupportedCommand("execute_script"), "Script execution command accepted.");
        string normalized;
        Assert(BrowserLocalAutomationPolicy.TryNormalizeUrl("https://example.com/a", out normalized), "HTTPS URL rejected.");
        Assert(normalized == "https://example.com/a", "Automation URL normalization changed unexpectedly.");
        Assert(!BrowserLocalAutomationPolicy.TryNormalizeUrl("file:///c:/secret.txt", out normalized), "File URL accepted.");
        Assert(!BrowserLocalAutomationPolicy.TryNormalizeUrl("https://user:pass@example.com/", out normalized), "Credential-bearing URL accepted.");
        Assert(BrowserLocalAutomationPolicy.FixedTimeTokenEquals("abc", "abc"), "Equal automation tokens rejected.");
        Assert(!BrowserLocalAutomationPolicy.FixedTimeTokenEquals("abc", "abd"), "Unequal automation tokens accepted.");
    }

    private static void TestPopupPolicy()
    {
        BrowserPopupDecision unsolicited = BrowserPopupPolicy.Evaluate(
            "https://popup.example/ad", "https://news.example/story",
            false, new string[0], true, true
        );
        Assert(!unsolicited.Allowed && unsolicited.Reason == "page_new_window_denied",
            "Unsolicited popup was not denied by default.");
        BrowserPopupDecision clickBound = BrowserPopupPolicy.Evaluate(
            "https://popup.example/", "https://news.example/",
            true, new string[0], true, true
        );
        Assert(!clickBound.Allowed,
            "Page popup was allowed without exact permission.");
        BrowserPopupDecision permission = BrowserPopupPolicy.Evaluate(
            "https://popup.example/", "https://news.example/article",
            true, new[] { "https://news.example" }, true, true
        );
        Assert(permission.Allowed && permission.Reason == "explicit_site_permission",
            "Exact-site popup permission was not honored.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "https://popup.example/", "https://sub.news.example/",
            true, new[] { "https://news.example" }, true, true
        ).Allowed, "Popup permission widened silently to a subdomain.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "file:///c:/secret.txt", "https://news.example/",
            true, new string[0], true, true
        ).Allowed, "User gesture allowed an unsafe popup target.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "about:blank", "https://news.example/",
            true, new[] { "https://news.example" }, true, true
        ).Allowed, "Exact-site permission allowed an opener-dependent blank popup.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "http://popup.example/", "https://news.example/",
            true, new[] { "https://news.example" }, true, true
        ).Allowed, "Exact-site permission allowed an insecure popup target.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "https://user:password@popup.example/", "https://news.example/",
            true, new[] { "https://news.example" }, true, true
        ).Allowed, "Exact-site permission allowed a credential-bearing popup target.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "https://popup.example/" + new string('a', BrowserPopupPolicy.MaximumPopupUriLength),
            "https://news.example/", true, new[] { "https://news.example" }, true, true
        ).Allowed, "Exact-site permission allowed an overlong popup target.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "https://popup.example/\nunsafe", "https://news.example/",
            true, new[] { "https://news.example" }, true, true
        ).Allowed, "Exact-site permission allowed a control character in a popup target.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "https://popup.example/", "https://news.example/",
            true, new string[0], false, true
        ).Allowed, "Popup bypassed the tab limit.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "https://popup.example/", "https://news.example/",
            false, new[] { "https://news.example" }, true, true
        ).Allowed, "Background popup bypassed exact-site permission.");
        Assert(!BrowserPopupPolicy.Evaluate(
            "https://popup.example/", "https://news.example/",
            true, new[] { "https://news.example" }, true, false
        ).Allowed, "Burst popup bypassed the native rate limit.");
        string[] knownSites = { "https://chatgpt.com/", "https://www.facebook.com/", "https://www.google.com/", "https://github.com/", "https://www.microsoft.com/", "https://www.icloud.com/" };
        foreach (string site in knownSites)
        {
            Assert(BrowserPopupPolicy.Evaluate("https://accounts.google.com/o/oauth2/auth", site,
                true, new string[0], true, true).Allowed, "Builtin login popup denied: " + site);
            Assert(!BrowserPopupPolicy.Evaluate("https://accounts.google.com/", site,
                false, new string[0], true, true).Allowed, "Background builtin login popup allowed.");
            Assert(!BrowserPopupPolicy.Evaluate("https://accounts.google.com/", site,
                true, new string[0], true, false).Allowed, "Builtin login burst allowed.");
            Assert(!BrowserPopupPolicy.Evaluate("https://accounts.google.com/", site,
                true, new string[0], false, true).Allowed, "Builtin login bypassed tab limit.");
            Assert(!BrowserPopupPolicy.Evaluate("https://accounts.google.com/", site,
                true, new string[0], true, true, true).Allowed, "Strict mode silently allowed builtin login popup.");
        }
        foreach (string spoof in new[] { "https://chatgpt.com.evil.test/", "https://evilchatgpt.com/", "http://chatgpt.com/", "https://chatgpt.com:444/", "https://www.youtube.com/", "https://youtube-nocookie.com/", "https://unknown.example/" })
            Assert(!BrowserPopupPolicy.Evaluate("https://accounts.google.com/", spoof,
                true, new string[0], true, true).Allowed, "Builtin login accepted unsafe or excluded source: " + spoof);
        foreach (string spoof in new[] { "https://accounts.google.com.evil.test/", "https://googleads.g.doubleclick.net/", "https://accounts.google.com:444/", "http://accounts.google.com/", "https://user@accounts.google.com/", "javascript:alert(1)" })
            Assert(!BrowserPopupPolicy.Evaluate(spoof, "https://chatgpt.com/",
                true, new string[0], true, true).Allowed, "Builtin login accepted unsafe destination: " + spoof);
        Assert(!BrowserRequestPolicy.IsReviewedThirdPartyTracker("https://chatgpt.com/", "https://challenges.cloudflare.com/turnstile/v0/api.js", new[] { "cloudflare.com" }), "Login challenge blocked as reviewed tracker.");
        Assert(!BrowserRequestPolicy.IsReviewedThirdPartyTracker("https://www.facebook.com/", "https://connect.facebook.net/en_US/sdk.js", new[] { "facebook.net" }), "Facebook functional login resource blocked.");
        Assert(!BrowserRequestPolicy.IsReviewedThirdPartyTracker("https://chatgpt.com/", "https://cdn.oaistatic.com/app.js", new[] { "oaistatic.com" }), "ChatGPT CDN blocked.");
        Assert(BrowserRequestPolicy.IsReviewedThirdPartyTracker("https://chatgpt.com/", "https://challenges.cloudflare.com/turnstile/v0/api.js", new[] { "cloudflare.com" }, false), "Strict guard reviewed tracker exception widened.");
        Assert(BrowserRequestPolicy.IsReviewedThirdPartyTracker("https://youtube.com/", "https://accounts.google.com/script.js", new[] { "google.com" }), "YouTube silently inherited login compatibility.");
        const string adResource = "https://googleads.g.doubleclick.net/pagead/id";
        string[] adTracker = { "doubleclick.net" };
        foreach (string youtube in new[] { "https://www.youtube.com/", "https://www.youtube-nocookie.com/" })
        {
            Assert(!BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                youtube, adResource, adTracker, allowYoutubePlayback: true), "The YouTube playback exception did not apply.");
            Assert(BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                youtube, adResource, adTracker, loginCompatibility: false), "Strict filtering lost its YouTube coverage.");
        }
        foreach (string other in new[] { "https://youtube.com.example.org/", "https://fakeyoutube.com/", "http://youtube.com/", "https://youtube.com:444/" })
            Assert(BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                other, adResource, adTracker, allowYoutubePlayback: true), "An unrelated or nonstandard origin inherited the playback exception.");
        Assert(BrowserRequestPolicy.IsReviewedThirdPartyTracker("https://news.example/", "https://connect.facebook.net/sdk.js", new[] { "facebook.net" }), "Unknown site received login compatibility.");
        Assert(!BrowserLoginCompatibility.IsFunctionalResource("https://chatgpt.com/", "https://cdn.oaistatic.com.evil.test/app.js"), "CDN suffix spoof accepted.");
        Assert(!BrowserLoginCompatibility.IsFunctionalResource("https://chatgpt.com/", "https://cdn.oaistatic.com:444/app.js"), "Nonstandard CDN port accepted.");

        const string Gmail = "https://mail.google.com/mail/";
        foreach (string host in new[] { "mail-pa.googleapis.com", "clients6.google.com",
            "mail-attachment.googleusercontent.com" })
        {
            string resource = "https://" + host + "/fixture";
            Assert(BrowserLoginCompatibility.IsFunctionalResource(Gmail, resource),
                "Gmail service host was omitted: " + host);
            Assert(!BrowserLoginCompatibility.IsFunctionalResource("https://unrelated.example/", resource),
                "Gmail exception leaked across sites: " + host);
        }
        Assert(BrowserRequestPolicy.IsReviewedThirdPartyTracker(Gmail,
            "https://google-analytics.com/collect", new[] { "google-analytics.com" }),
            "Gmail gained a blanket tracker exception.");
        Assert(BrowserLoginCompatibility.IsFunctionalResource("https://chatgpt.com/",
            "https://cdn.workos.com/fixture.js"), "ChatGPT login asset was omitted.");
        Assert(BrowserLoginCompatibility.PreservesNavigationQuery(
            "https://accounts.google.com/o/oauth2/v2/auth?state=opaque&utm_source=fixture"),
            "Google login parameters could be rewritten.");
        Assert(BrowserLoginCompatibility.PreservesNavigationQuery(
            "https://setup.auth.openai.com/?state=opaque&utm_source=fixture"),
            "ChatGPT login parameters could be rewritten.");
        Assert(!BrowserLoginCompatibility.PreservesNavigationQuery(
            "https://mail.google.com.evil.example/?utm_source=fixture"),
            "An unrelated site bypassed tracking cleanup.");
        List<string> normalized = BrowserPopupPolicy.NormalizeAllowedOrigins(new[]
        {
            "https://NEWS.example/path", "https://news.example", "http://news.example",
            "file:///tmp/a"
        });
        Assert(normalized.Count == 1 && normalized[0] == "https://news.example",
            "Popup permission origins were not normalized and deduplicated exactly.");
        Assert(BrowserPopupPolicy.NormalizeAllowedOrigins(
            Enumerable.Range(0, 150).Select(index => "https://site" + index.ToString() + ".example")
        ).Count == BrowserPopupPolicy.MaximumAllowedOrigins,
            "Popup permission origin list exceeded its storage bound.");
    }

    private static void TestCredentialCsvImport(string root)
    {
        Directory.CreateDirectory(root);
        string chromium = Path.Combine(root, "chromium.csv");
        File.WriteAllText(
            chromium,
            "name,url,username,password,note\r\n" +
            "Example,https://EXAMPLE.com/login,reporter,secret,primary\r\n" +
            "Duplicate,https://example.com/other,reporter,other,duplicate\r\n" +
            "Unsafe,http://example.net,person,bad,rejected\r\n" +
            "Quoted,https://news.example,editor,\"comma,password\",\"quoted \"\"note\"\"\"\r\n",
            new UTF8Encoding(false)
        );
        BrowserCredentialImportPlan plan = BrowserCredentialImportPolicy.ParseExport(chromium);
        Assert(plan.SourceFormat.Contains("Chrome"), "Chromium export format was not recognized.");
        Assert(plan.DataRows == 4, "Credential import data-row count is wrong.");
        Assert(plan.Candidates.Count == 2, "Credential import candidate count is wrong.");
        Assert(plan.DuplicateRows == 1, "Credential import duplicate was not counted.");
        Assert(plan.InvalidRows == 1, "Credential import insecure row was not counted invalid.");
        Assert(plan.Candidates[0].Url == "https://example.com", "Imported URL was not origin-bound.");
        Assert(plan.Candidates[1].Password == "comma,password", "Quoted CSV password was parsed incorrectly.");
        Assert(plan.Candidates[0].DisplayName == "Example", "Imported Chromium display name was not retained.");
        Assert(BrowserCredentialImportPolicy.SourceMatchesPlan(chromium, plan),
            "Unchanged credential export did not match its preview hash.");

        FakeImportVault vault = new FakeImportVault(true);
        vault.Entries.Add(new BrowserVaultEntry
        {
            Id = "existing", Url = "https://example.com", Username = "reporter",
            Password = "do-not-overwrite", Notes = String.Empty
        });
        BrowserCredentialImportResult result = BrowserCredentialImportPolicy.ImportNoOverwrite(vault, plan);
        Assert(result.Imported == 1 && result.ExistingSkipped == 1, "Exact identity dedupe result is wrong.");
        Assert(vault.Entries.First(entry => entry.Id == "existing").Password == "do-not-overwrite",
            "Import overwrote an existing credential.");

        string firefox = Path.Combine(root, "firefox.csv");
        File.WriteAllText(firefox,
            "url,username,password,httpRealm,formActionOrigin,guid,timeCreated,timeLastUsed,timePasswordChanged\n" +
            "https://mozilla.example/login,user,pw,,,id,1,2,3\n", new UTF8Encoding(false));
        Assert(BrowserCredentialImportPolicy.ParseExport(firefox).Candidates.Count == 1,
            "Firefox password export was not accepted.");

        string chromiumFour = Path.Combine(root, "chromium-four.csv");
        File.WriteAllText(chromiumFour,
            "name,url,username,password\nSite,https://four.example/path,user,pw\n", new UTF8Encoding(false));
        Assert(BrowserCredentialImportPolicy.ParseExport(chromiumFour).Candidates.Count == 1,
            "Four-column Chromium password export was not accepted.");

        File.AppendAllText(chromium, "changed");
        Assert(!BrowserCredentialImportPolicy.SourceMatchesPlan(chromium, plan),
            "Changed credential export still matched its preview hash.");

        string unknown = Path.Combine(root, "unknown.csv");
        File.WriteAllText(unknown, "site,user,secret\nhttps://example.com,u,p\n", new UTF8Encoding(false));
        bool unknownRejected = false;
        try { BrowserCredentialImportPolicy.ParseExport(unknown); }
        catch (InvalidDataException) { unknownRejected = true; }
        Assert(unknownRejected, "Unknown credential CSV headers were accepted.");

        bool lockedRejected = false;
        try { BrowserCredentialImportPolicy.ImportNoOverwrite(new FakeImportVault(false), plan); }
        catch (InvalidOperationException) { lockedRejected = true; }
        Assert(lockedRejected, "Locked vault accepted a credential import.");

        FakeImportVault failing = new FakeImportVault(true) { FailOnSaveNumber = 2 };
        bool failedClosed = false;
        try { BrowserCredentialImportPolicy.ImportNoOverwrite(failing, plan); }
        catch (InvalidOperationException) { failedClosed = true; }
        Assert(failedClosed && failing.Entries.Count == 0, "Failed import did not roll back created records.");
    }

    private static void TestCredentialWorkflowPolicy(string root)
    {
        string normalized = BrowserCredentialWorkflowPolicy.NormalizeSecureOrigin(
            "https://EXAMPLE.com:443/login?next=one"
        );
        Assert(normalized == "https://example.com", "Secure origin did not normalize.");
        Assert(
            BrowserCredentialWorkflowPolicy.NormalizeSecureOrigin("https://example.com:8443/a") ==
                "https://example.com:8443",
            "Non-default origin port was lost."
        );
        bool insecureRejected = false;
        try { BrowserCredentialWorkflowPolicy.NormalizeSecureOrigin("http://example.com/login"); }
        catch (ArgumentException) { insecureRejected = true; }
        Assert(insecureRejected, "Insecure credential origin was accepted.");

        string request = Guid.NewGuid().ToString("N");
        string json = "{\"schema\":\"zsec.browser.credential-save-candidate.v1\"," +
            "\"request_id\":\"" + request + "\",\"origin\":\"https://example.com/login\"," +
            "\"username\":\"reporter@example.com\",\"password\":\"test-secret\"}";
        BrowserCredentialMessage message = BrowserCredentialMessage.Parse(
            json, new Uri("https://example.com/account")
        );
        Assert(message.Origin == "https://example.com", "Message origin was not normalized.");
        Assert(message.Kind == BrowserCredentialMessageKind.SaveCandidate, "Message kind is wrong.");
        bool spoofRejected = false;
        try { BrowserCredentialMessage.Parse(json, new Uri("https://evil.example/")); }
        catch (InvalidDataException) { spoofRejected = true; }
        Assert(spoofRejected, "Credential message source-origin spoofing was accepted.");
        bool extraRejected = false;
        try
        {
            BrowserCredentialMessage.Parse(
                json.Substring(0, json.Length - 1) + ",\"command\":\"save\"}",
                new Uri("https://example.com/")
            );
        }
        catch (InvalidDataException) { extraRejected = true; }
        Assert(extraRejected, "Unexpected credential-message field was accepted.");
        string fillJson = "{\"schema\":\"zsec.browser.credential-fill-request.v1\"," +
            "\"request_id\":\"" + Guid.NewGuid().ToString("N") +
            "\",\"origin\":\"https://example.com/\"}";
        BrowserCredentialMessage fillMessage = BrowserCredentialMessage.Parse(
            fillJson, new Uri("https://example.com/login")
        );
        Assert(fillMessage.Kind == BrowserCredentialMessageKind.FillRequest, "Fill schema failed.");
        Assert(fillMessage.Password == null, "Fill request unexpectedly carried a password.");
        BrowserCredentialRequestTracker requests = new BrowserCredentialRequestTracker();
        string issuedRequest = requests.Issue();
        Assert(requests.Consume(issuedRequest), "Issued credential request was not accepted.");
        Assert(!requests.Consume(issuedRequest), "Credential request replay was accepted.");

        BrowserSettings settings = BrowserSettings.CreateDefault();
        Assert(!settings.PasswordSaveEnabled, "Password saving must default off.");
        Assert(!settings.PasswordAutofillEnabled, "Password autofill must default off.");
        BrowserCredentialPromptPlan disabled = BrowserCredentialWorkflowPolicy.EvaluateSavePrompt(
            settings, message, new BrowserVaultEntry[0]
        );
        Assert(disabled.Kind == BrowserCredentialPromptKind.None, "Disabled save policy prompted.");
        settings.PasswordSaveEnabled = true;
        BrowserCredentialPromptPlan save = BrowserCredentialWorkflowPolicy.EvaluateSavePrompt(
            settings, message, new BrowserVaultEntry[0]
        );
        Assert(save.Kind == BrowserCredentialPromptKind.Save, "New credential did not request save.");
        BrowserVaultEntry acceptedSave = BrowserCredentialWorkflowPolicy.BuildAcceptedSave(
            message, save, BrowserCredentialPromptDecision.Save, null
        );
        Assert(
            acceptedSave.Url == "https://example.com" && acceptedSave.Password == "test-secret",
            "Accepted save did not produce the exact validated candidate."
        );
        BrowserVaultEntry existing = new BrowserVaultEntry
        {
            Id = Guid.NewGuid().ToString("N"),
            Url = "https://example.com/other-path",
            Username = message.Username,
            Password = "old-secret"
        };
        BrowserCredentialPromptPlan update = BrowserCredentialWorkflowPolicy.EvaluateSavePrompt(
            settings, message, new[] { existing }
        );
        Assert(update.Kind == BrowserCredentialPromptKind.Update, "Changed password did not request update.");
        BrowserVaultEntry acceptedUpdate = BrowserCredentialWorkflowPolicy.BuildAcceptedSave(
            message, update, BrowserCredentialPromptDecision.Update, existing
        );
        Assert(
            acceptedUpdate.Id == existing.Id && acceptedUpdate.Password == "test-secret",
            "Accepted update did not preserve identity and replace only the password."
        );
        bool mismatchedDecisionRejected = false;
        try
        {
            BrowserCredentialWorkflowPolicy.BuildAcceptedSave(
                message, update, BrowserCredentialPromptDecision.Save, existing
            );
        }
        catch (InvalidOperationException) { mismatchedDecisionRejected = true; }
        Assert(mismatchedDecisionRejected, "Mismatched save/update prompt decision was accepted.");
        existing.Password = message.Password;
        BrowserCredentialPromptPlan unchanged = BrowserCredentialWorkflowPolicy.EvaluateSavePrompt(
            settings, message, new[] { existing }
        );
        Assert(unchanged.Kind == BrowserCredentialPromptKind.None, "Unchanged password prompted again.");
        BrowserCredentialWorkflowPolicy.ApplyPromptDecision(
            settings, message.Origin, BrowserCredentialPromptDecision.NeverForSite
        );
        Assert(
            BrowserCredentialWorkflowPolicy.IsNeverSaveOrigin(settings, "https://example.com/path"),
            "Never-save decision did not persist in settings."
        );
        Assert(
            BrowserCredentialWorkflowPolicy.EvaluateSavePrompt(
                settings, message, new BrowserVaultEntry[0]
            ).Kind == BrowserCredentialPromptKind.None,
            "Never-save site still prompted."
        );

        settings.PasswordAutofillEnabled = true;
        BrowserVaultEntry subdomain = new BrowserVaultEntry
        {
            Id = Guid.NewGuid().ToString("N"),
            Url = "https://sub.example.com/",
            Username = "sub",
            Password = "sub-secret"
        };
        IList<BrowserVaultEntry> fill = BrowserCredentialWorkflowPolicy.SelectAutofillEntries(
            settings,
            new Uri("https://example.com/login"),
            true,
            new[] { existing, subdomain }
        );
        Assert(fill.Count == 1 && fill[0].Id == existing.Id, "Autofill was not exact-origin scoped.");
        Assert(
            BrowserCredentialWorkflowPolicy.SelectAutofillEntries(
                settings, new Uri("https://example.com/"), false, new[] { existing }
            ).Count == 0,
            "Autofill was allowed in a child frame."
        );

        BrowserSettings assistantSettings = BrowserSettings.CreateDefault();
        assistantSettings.PasswordSaveEnabled = true;
        assistantSettings.PasswordAutofillEnabled = true;
        int persisted = 0;
        BrowserVaultService assistantVault = new BrowserVaultService(root);
        BrowserLoginAssistant assistant = new BrowserLoginAssistant(
            assistantVault,
            delegate { return assistantSettings; },
            delegate { persisted++; }
        );
        string assistantRequest = Guid.NewGuid().ToString("N");
        string captureScript = assistant.BuildCaptureScript(
            assistantRequest,
            "https://login.example/path"
        );
        Assert(
            captureScript.Contains("zsec.browser.credential-save-candidate.v1") &&
                captureScript.Contains(assistantRequest),
            "Login capture script omitted its strict schema or request ID."
        );
        string assistantJson = "{\"schema\":\"zsec.browser.credential-save-candidate.v1\"," +
            "\"request_id\":\"" + assistantRequest + "\",\"origin\":\"https://login.example\"," +
            "\"username\":\"reporter\",\"password\":\"assistant-test-secret\"}";
        BrowserCredentialMessage assistantMessage = assistant.ParseCapture(
            assistantJson,
            "https://login.example/form",
            "https://login.example/account"
        );
        Assert(assistantMessage != null, "Exact-origin login capture was rejected.");
        Assert(
            assistant.ParseCapture(
                assistantJson,
                "https://login.example/form",
                "https://different.example/account"
            ) == null,
            "Cross-origin login capture was accepted."
        );
        BrowserCredentialPromptPlan assistantPlan = assistant.EvaluateSave(assistantMessage);
        Assert(assistantPlan.Kind == BrowserCredentialPromptKind.Save, "Login save was not planned.");
        BrowserVaultEntry assistantSaved = assistant.Save(
            assistantMessage,
            assistantPlan,
            BrowserCredentialPromptDecision.Save
        );
        Assert(assistantSaved.Id != null, "Confirmed login save did not reach the vault.");
        Assert(
            assistant.CredentialsForOrigin(new Uri("https://login.example/next")).Count == 1,
            "Exact-origin saved login was not selected for autofill."
        );
        Assert(
            assistant.CredentialsForOrigin(new Uri("https://sub.login.example/")).Count == 0,
            "Subdomain received another origin's saved login."
        );
        assistant.NeverForOrigin("https://blocked.example/path");
        Assert(persisted == 1, "Never-for-site did not request settings persistence.");
        assistantVault.Dispose();

        BrowserDataStore store = new BrowserDataStore(root);
        BrowserProductData data = store.Load();
        data.Settings.PasswordSaveEnabled = true;
        data.Settings.PasswordAutofillEnabled = true;
        data.Settings.PasswordNeverSaveOrigins = new List<string>
        {
            "https://EXAMPLE.com/path", "https://example.com", "http://unsafe.example"
        };
        store.Save(data);
        BrowserProductData loaded = store.Load();
        Assert(loaded.SchemaVersion == 5, "Credential-settings schema version is wrong.");
        Assert(loaded.Settings.PasswordSaveEnabled, "Password-save opt-in did not persist.");
        Assert(loaded.Settings.PasswordAutofillEnabled, "Autofill opt-in did not persist.");
        Assert(
            loaded.Settings.PasswordNeverSaveOrigins.SequenceEqual(new[] { "https://example.com" }),
            "Never-save origins did not normalize and deduplicate."
        );
        BrowserSettings copied = loaded.Settings.Copy();
        copied.PasswordNeverSaveOrigins.Add("https://copy.example");
        Assert(
            loaded.Settings.PasswordNeverSaveOrigins.Count == 1,
            "Settings copy shared the mutable never-save origin list."
        );
    }

    private static void TestPasswordVault(string root)
    {
        BrowserVaultService service = new BrowserVaultService(root);
        BrowserVaultStatus before = service.GetStatus();
        Assert(!before.IsUnlocked, "Password vault must begin locked.");
        service.Unlock();
        BrowserVaultEntry saved = service.Save(new BrowserVaultEntry
        {
            DisplayName = "Investigations mailbox",
            Url = "https://example.com/login",
            Username = "journalist@example.com",
            Password = "test-only-secret-value",
            Notes = "Test fixture only"
        });
        Assert(saved.Id.Length == 32, "Password record ID is invalid.");
        Assert(service.GetStatus().EntryCount == 1, "Password vault count is wrong.");
        Assert(service.Search("journalist").Count == 1, "Password vault search failed.");
        Assert(service.Search("Investigations").Count == 1, "Password vault display-name search failed.");
        Assert(service.Search("example.com journalist").Count == 1, "Password vault multi-field search failed.");
        Assert(service.Search("test-only-secret-value").Count == 0, "Password plaintext was searched.");
        Assert(service.Search(String.Empty)[0].Password == null, "Password was returned in search metadata.");
        service.Lock();
        bool locked = false;
        try { service.Get(saved.Id); }
        catch (InvalidOperationException) { locked = true; }
        Assert(locked, "Locked password vault exposed a record.");
        service.Unlock();
        BrowserVaultEntry loaded = service.Get(saved.Id);
        Assert(loaded.Password == "test-only-secret-value", "Password vault round trip failed.");
        string vaultRoot = Path.Combine(root, "password-vault");
        string atRest = String.Join("", Directory.GetFiles(
            vaultRoot, "*.json", SearchOption.AllDirectories
        ).Select(path => File.ReadAllText(path, Encoding.UTF8)));
        Assert(!atRest.Contains("test-only-secret-value"), "Password appeared in plaintext at rest.");
        Assert(!atRest.Contains("journalist@example.com"), "Username appeared in plaintext at rest.");
        loaded.Password = "replacement-test-secret";
        BrowserVaultEntry updated = service.Save(loaded);
        Assert(service.Get(updated.Id).Password == "replacement-test-secret", "Password update failed.");
        string generated = service.GeneratePassword(new BrowserPasswordGenerationOptions
        {
            Length = 32,
            IncludeUppercase = true,
            IncludeLowercase = true,
            IncludeDigits = true,
            IncludeSymbols = true
        });
        Assert(generated.Length == 32, "Generated password length is wrong.");
        Assert(generated.Any(Char.IsUpper), "Generated password omitted uppercase.");
        Assert(generated.Any(Char.IsLower), "Generated password omitted lowercase.");
        Assert(generated.Any(Char.IsDigit), "Generated password omitted digits.");
        Assert(generated.Any(character => !Char.IsLetterOrDigit(character)), "Generated password omitted symbols.");
        service.Delete(updated.Id);
        Assert(service.GetStatus().EntryCount == 0, "Password deletion failed.");
        service.Dispose();
    }

    private static void TestPasswordVaultTamperFailsClosed(string root)
    {
        BrowserPasswordVault vault = new BrowserPasswordVault(root);
        vault.Initialize();
        string id = vault.Store("https://example.org/login", "test", "tamper-fixture");
        string path = Path.Combine(root, "password-vault", "records", id + ".json");
        string document = File.ReadAllText(path, Encoding.UTF8);
        int marker = document.IndexOf("\"ciphertext\":\"", StringComparison.Ordinal);
        Assert(marker >= 0, "Password record ciphertext was not found.");
        int value = marker + "\"ciphertext\":\"".Length;
        char replacement = document[value] == 'A' ? 'B' : 'A';
        document = document.Substring(0, value) + replacement + document.Substring(value + 1);
        File.WriteAllText(path, document, new UTF8Encoding(false));
        bool rejected = false;
        try { vault.Retrieve(id); }
        catch (Exception exception)
        {
            rejected = exception is CryptographicException || exception is InvalidDataException;
        }
        Assert(rejected, "Tampered password ciphertext was accepted.");
        vault.Dispose();
    }

    private static void TestPasswordVaultUiPolicy()
    {
        BrowserVaultEntry entry = new BrowserVaultEntry
        {
            DisplayName = "Daily News Login",
            Url = "https://news.example/login",
            Username = "Reporter@Example.com",
            Password = "test-only-value",
            Notes = "Investigations desk"
        };
        Assert(BrowserVaultUiPolicy.ValidateEntry(entry) == null, "Valid vault entry was rejected.");
        Assert(BrowserVaultUiPolicy.Matches(entry, "reporter"), "Username search is not case-insensitive.");
        Assert(BrowserVaultUiPolicy.Matches(entry, "daily news"), "Display-name multi-term search failed.");
        Assert(BrowserVaultUiPolicy.Matches(entry, "news.example reporter"), "Cross-field search failed.");
        Assert(BrowserVaultUiPolicy.Matches(entry, "investigations"), "Notes search failed.");
        Assert(!BrowserVaultUiPolicy.Matches(entry, "test-only-value"), "Password content was included in search.");
        Assert(!BrowserVaultUiPolicy.Matches(entry, "unrelated"), "Search matched unrelated content.");
        entry.Url = "javascript:alert(1)";
        Assert(BrowserVaultUiPolicy.ValidateEntry(entry) != null, "Unsafe vault URL was accepted.");

        BrowserPasswordGenerationOptions invalid =
            BrowserPasswordGenerationOptions.CreateDefault();
        invalid.Length = 8;
        Assert(
            BrowserVaultUiPolicy.ValidateGenerationOptions(invalid) != null,
            "Short generated-password policy was accepted."
        );

        DateTime start = new DateTime(2026, 8, 22, 20, 0, 0, DateTimeKind.Utc);
        BrowserVaultAutoLockController autoLock = new BrowserVaultAutoLockController(5, start);
        Assert(!autoLock.ShouldLock(start.AddMinutes(4)), "Vault locked before idle timeout.");
        Assert(autoLock.ShouldLock(start.AddMinutes(5)), "Vault did not lock at idle timeout.");
        autoLock.Touch(start.AddMinutes(5));
        Assert(!autoLock.ShouldLock(start.AddMinutes(9)), "Vault activity did not reset timeout.");

        TestClipboard clipboard = new TestClipboard();
        BrowserSensitiveClipboardController sensitive =
            new BrowserSensitiveClipboardController(clipboard);
        sensitive.Copy("secret-one");
        Assert(sensitive.HasPendingValue, "Sensitive clipboard state was not tracked.");
        Assert(sensitive.ClearPending(), "Unchanged sensitive clipboard value was not cleared.");
        sensitive.Copy("secret-two");
        clipboard.Value = "new-user-value";
        Assert(!sensitive.ClearPending(), "Changed user clipboard content was incorrectly cleared.");
        Assert(clipboard.Value == "new-user-value", "Changed clipboard content was not preserved.");

        BrowserSecretRevealController reveal = new BrowserSecretRevealController(
            BrowserVaultUiPolicy.RevealSeconds
        );
        reveal.Reveal(start);
        Assert(reveal.IsRevealed, "Password reveal state was not recorded.");
        Assert(
            !reveal.ShouldConceal(start.AddSeconds(BrowserVaultUiPolicy.RevealSeconds - 1)),
            "Password reveal ended before its bounded timeout."
        );
        Assert(
            reveal.ShouldConceal(start.AddSeconds(BrowserVaultUiPolicy.RevealSeconds)),
            "Password reveal did not end at its bounded timeout."
        );
        reveal.Conceal();
        Assert(!reveal.IsRevealed, "Explicit concealment retained reveal state.");
    }

    private sealed class TestClipboard : IBrowserClipboard
    {
        internal string Value { get; set; }

        public void SetSensitiveText(string value) { Value = value; }

        public bool ClearIfUnchanged(string expectedValue)
        {
            if (!String.Equals(Value, expectedValue, StringComparison.Ordinal)) return false;
            Value = null;
            return true;
        }
    }

    private static void TestPasswordVaultKeyFailure(string root)
    {
        BrowserPasswordVault vault = new BrowserPasswordVault(root);
        vault.Initialize();
        vault.Lock();
        string keyPath = Path.Combine(root, "password-vault", "device-key.json");
        string document = File.ReadAllText(keyPath, Encoding.UTF8);
        int marker = document.IndexOf("\"protected_key\":\"", StringComparison.Ordinal);
        Assert(marker >= 0, "Protected DPAPI key was not found.");
        int value = marker + "\"protected_key\":\"".Length;
        char replacement = document[value] == 'A' ? 'B' : 'A';
        File.WriteAllText(
            keyPath,
            document.Substring(0, value) + replacement + document.Substring(value + 1),
            new UTF8Encoding(false)
        );
        bool rejected = false;
        try { vault.Unlock(); }
        catch (Exception exception)
        {
            rejected = exception is CryptographicException || exception is InvalidDataException;
        }
        Assert(rejected, "Changed or wrong-user DPAPI material was accepted.");
        Assert(!vault.IsUnlocked, "Failed DPAPI unlock left the vault unlocked.");
        vault.Dispose();
    }

    private static void TestDefaultsAndRoundTrip(string root)
    {
        BrowserDataStore store = new BrowserDataStore(root);
        BrowserProductData data = store.Load();
        Assert(data.SchemaVersion == 5, "Default schema version is wrong.");
        Assert(data.Settings.StartupMode == "restore", "Default startup mode is wrong.");
        Assert(data.Settings.RecordHistory, "History should be enabled by default.");
        Assert(data.Settings.MinimizeToTray, "Minimize-to-tray should be available by default.");
        Assert(data.Settings.CloseToTray, "The close button must default to the notification area.");
        Assert(data.Settings.AskDownloadLocation, "Download location prompting should default on.");
        Assert(!data.Settings.BlockYoutubeAds, "YouTube playback should allow ads by default.");
        Assert(data.Settings.SearchEngine == "brave", "Brave Search should be the default.");
        Assert(data.Settings.Theme == "soft_dark", "Soft dark should be the default theme.");
        Assert(data.Settings.AccentColor == "teal", "Teal should be the default accent.");

        data.Settings.StartupMode = "custom";
        data.Settings.CustomStartupUrl = "https://example.com/start";
        data.Settings.BlockYoutubeAds = true;
        data.Settings.NativeStrictMode = true;
        data.Settings.Theme = "slate";
        data.Settings.AccentColor = "violet";
        store.Save(data);
        BrowserProductData loaded = store.Load();
        Assert(loaded.Settings.StartupMode == "custom", "Startup mode did not persist.");
        Assert(loaded.Settings.CustomStartupUrl == "https://example.com/start", "Custom startup URL did not normalize.");
        Assert(loaded.Settings.NativeStrictMode, "Native strict mode did not persist.");
        Assert(loaded.Settings.BlockYoutubeAds, "An explicit YouTube blocking choice did not persist.");
        Assert(loaded.Settings.Theme == "slate", "Theme did not persist.");
        Assert(loaded.Settings.AccentColor == "violet", "Accent did not persist.");

        loaded.Settings.CustomStartupUrl = "javascript:alert(1)";
        loaded.Settings.StartupMode = "custom";
        store.Save(loaded);
        BrowserProductData sanitized = store.Load();
        Assert(
            sanitized.Settings.CustomStartupUrl == "https://talktoai.org/zero-browser/",
            "Unsafe startup URL was not replaced."
        );
    }

    private static void TestSessionRestore(string root)
    {
        Directory.CreateDirectory(root);
        var store = new BrowserDataStore(root);
        File.WriteAllText(store.StatePath,
            "{\"SchemaVersion\":4,\"Settings\":{\"BlockYoutubeAds\":true,\"SearchEngine\":\"google\"}}");
        var migrated = store.Load();
        Assert(migrated.SchemaVersion == 5 && !migrated.Settings.BlockYoutubeAds,
            "Existing profiles did not migrate to YouTube playback compatibility.");
        Assert(migrated.Settings.SearchEngine == "google", "YouTube migration changed the search choice.");
        File.WriteAllText(store.StatePath,
            "{\"SchemaVersion\":3,\"Settings\":{\"StartupMode\":\"home\",\"RecordHistory\":true,\"CloseToTray\":false}}");
        var data = store.Load();
        Assert(data.Settings.CloseToTray && data.Settings.StartupMode == "restore",
            "An existing default profile did not migrate to tray and session restore.");
        const string gmail = "https://mail.google.com/mail/u/0/#inbox";
        data.LastSession = new BrowserSession
        {
            Tabs = new List<string> { BrowserSession.NewTabUrl, "file:///private", gmail,
                "https://name:secret@example.com/", gmail },
            SelectedIndex = 2
        };
        store.Save(data);
        data = store.Load();
        Assert(data.LastSession.Tabs.SequenceEqual(new[] { BrowserSession.NewTabUrl, gmail, gmail }) &&
            data.LastSession.SelectedIndex == 1, "Session restore lost ordering, duplicates, selection, or a URL fragment.");
        data.Settings.NativeStrictMode = true;
        store.Save(data);
        Assert(store.Load().LastSession == null, "High-Risk mode retained the saved tab session.");

        data.Settings.NativeStrictMode = false;
        data.LastSession = new BrowserSession { Tabs = new List<string> { gmail } };
        store.ClearHistory(data);
        Assert(store.Load().LastSession == null, "Clearing history retained the saved tab session.");
    }

    private static void TestBookmarksAndImportExport(string root)
    {
        BrowserDataStore store = new BrowserDataStore(root);
        BrowserProductData data = store.Load();
        Assert(store.AddBookmark(data, "Example", "https://example.com/one"), "Bookmark was not added.");
        Assert(!store.AddBookmark(data, "Updated", "https://example.com/one"), "Duplicate bookmark was added.");
        Assert(data.Bookmarks.Count == 1, "Duplicate URL should update one bookmark.");
        Assert(data.Bookmarks[0].Title == "Updated", "Duplicate bookmark title was not updated.");
        Assert(store.AddBookmark(data, "Separate page", "https://EXAMPLE.com/One"), "Case-sensitive path was lost.");
        Assert(store.Load().Bookmarks.Count == 2, "Distinct paths were merged on reload.");
        Assert(store.RemoveBookmark(data, "https://EXAMPLE.com/One"), "Normalized host was not found.");
        Assert(data.Bookmarks.Count == 1 && data.Bookmarks[0].Url.EndsWith("/one"), "Wrong bookmark removed.");
        Assert(!store.AddBookmark(data, "Unsafe", "javascript:alert(1)"), "Unsafe bookmark URL was accepted.");

        store.AddBookmark(data, "Privacy News", "https://updates.example.org/articles/one");
        IReadOnlyList<BrowserBookmark> titleMatches = BrowserDataStore.SearchBookmarks(data.Bookmarks, "privacy");
        Assert(titleMatches.Count == 1 && titleMatches[0].Title == "Privacy News",
            "Bookmark title search did not match case-insensitively.");
        IReadOnlyList<BrowserBookmark> domainMatches = BrowserDataStore.SearchBookmarks(data.Bookmarks, "EXAMPLE.ORG");
        Assert(domainMatches.Count == 1 && domainMatches[0].Url.Contains("updates.example.org"),
            "Bookmark domain search did not match case-insensitively.");
        IReadOnlyList<BrowserBookmark> multiTermMatches = BrowserDataStore.SearchBookmarks(data.Bookmarks, "updates one");
        Assert(multiTermMatches.Count == 1, "Bookmark multi-term URL search did not require every term.");
        Assert(BrowserDataStore.SearchBookmarks(data.Bookmarks, "missing").Count == 0,
            "Bookmark search returned an unrelated item.");
        Assert(BrowserDataStore.SearchBookmarks(data.Bookmarks, "   ").Count == data.Bookmarks.Count,
            "Empty bookmark search did not return every item.");

        Directory.CreateDirectory(root);
        string export = Path.Combine(root, "bookmarks.html");
        store.ExportBookmarksHtml(data, export);
        string exported = File.ReadAllText(export, Encoding.UTF8);
        Assert(exported.Contains("NETSCAPE-Bookmark-file-1"), "Export is not bookmark HTML.");
        Assert(exported.Contains("https://example.com/one"), "Export omitted bookmark URL.");

        string importRoot = Path.Combine(root, "imported");
        Directory.CreateDirectory(importRoot);
        string import = Path.Combine(importRoot, "input.html");
        File.WriteAllText(
            import,
            "<!doctype html><a href=\"https://example.org/a\">Alpha</a>" +
            "<a href='http://example.net/b'>Beta</a>" +
            "<a href=\"javascript:alert(1)\">Unsafe</a>",
            new UTF8Encoding(false)
        );
        BrowserDataStore importedStore = new BrowserDataStore(importRoot);
        BrowserProductData importedData = importedStore.Load();
        int count = importedStore.ImportBookmarksHtml(importedData, import);
        Assert(count == 2, "Bookmark import count is wrong.");
        Assert(importedData.Bookmarks.Count == 2, "Bookmark import did not preserve two safe URLs.");
        Assert(importedData.Bookmarks.All(item => item.Url.StartsWith("http", StringComparison.Ordinal)), "Unsafe import survived.");
        Assert(importedStore.RemoveBookmark(importedData, "https://example.org/a"), "Bookmark removal failed.");
        Assert(importedData.Bookmarks.Count == 1, "Bookmark removal count is wrong.");
    }

    private static void TestHistoryPolicyAndBounds(string root)
    {
        BrowserDataStore store = new BrowserDataStore(root);
        BrowserProductData data = store.Load();
        store.AddHistory(data, "Example", "https://example.com/");
        Assert(data.History.Count == 1, "History entry was not recorded.");
        store.AddHistory(data, "Typed example", "https://example.com/", true);
        Assert(data.History.Count == 1, "A repeat visit should consolidate one URL.");
        Assert(data.History[0].TypedCount == 1, "Typed navigation count was not recorded.");
        data.Settings.RecordHistory = false;
        store.AddHistory(data, "Ignored", "https://example.org/");
        Assert(data.History.Count == 1, "Disabled history still recorded an entry.");

        data.Settings.RecordHistory = true;
        data.History.Clear();
        for (int index = 0; index < BrowserDataStore.MaximumHistoryEntries + 7; index++)
        {
            data.History.Add(new BrowserHistoryEntry
            {
                Title = "Entry " + index.ToString(),
                Url = "https://example.com/" + index.ToString(),
                VisitedAtUtc = "2026-08-22T00:00:00Z"
            });
        }
        store.Save(data);
        BrowserProductData bounded = store.Load();
        Assert(
            bounded.History.Count == BrowserDataStore.MaximumHistoryEntries,
            "History bound was not enforced."
        );
        store.ClearHistory(bounded);
        Assert(store.Load().History.Count == 0, "History clear did not persist.");
    }

    private static void TestBrowserMigration(string root)
    {
        Directory.CreateDirectory(root);
        string bookmarks = Path.Combine(root, "Bookmarks");
        File.WriteAllText(bookmarks,
            "{\"roots\":{\"bookmark_bar\":{\"children\":[" +
            "{\"name\":\"Existing\",\"url\":\"https://example.com/\"}," +
            "{\"name\":\"News\",\"url\":\"https://news.example/story\"}," +
            "{\"name\":\"Unsafe\",\"url\":\"javascript:alert(1)\"}]}}}",
            new UTF8Encoding(false));
        BrowserMigrationProfile profile = new BrowserMigrationProfile
        {
            Browser = "Brave", Name = "Default", Root = root, BookmarkPath = bookmarks
        };
        BrowserDataStore store = new BrowserDataStore(Path.Combine(root, "zsec"));
        BrowserProductData data = store.Load();
        store.AddBookmark(data, "Already here", "https://example.com/");
        BrowserMigrationPlan plan = BrowserMigrationPolicy.Preview(profile, data.Bookmarks);
        Assert(plan.Items.Count == 1, "Migration preview did not filter duplicate and unsafe URLs.");
        Assert(plan.DuplicateCount == 1, "Migration preview duplicate count is wrong.");
        Assert(plan.Items[0].Kind == "bookmark" && plan.Items[0].Url == "https://news.example/story",
            "Migration preview did not preserve the safe bookmark.");
        Assert(plan.SessionBoundary.Contains("Bookmark all tabs"), "Chromium session safety boundary is absent.");
        Assert(plan.HistoryBoundary.Contains("not available"), "Unavailable-history boundary is absent.");
        Assert(plan.PasswordBoundary.Contains("never decrypted"), "Chromium password boundary is absent.");
        Assert(plan.BookmarkCount == 1 && plan.HistoryCount == 0 && plan.TabCount == 0,
            "Migration per-kind preview counts are wrong.");
        Assert(BrowserMigrationPolicy.ImportBookmarks(store, data, plan) == 1,
            "One-click bookmark migration count is wrong.");
        Assert(data.Bookmarks.Count == 2, "One-click migration did not preserve existing bookmarks.");

        string busyDatabase = Path.Combine(root, "History");
        using (var writer = new FileStream(busyDatabase, FileMode.CreateNew, FileAccess.Write, FileShare.ReadWrite))
        {
            writer.WriteByte(0);
            writer.Flush();
            profile.HistoryPath = busyDatabase;
            var partialPreview = BrowserMigrationPolicy.Preview(profile, new List<BrowserBookmark>());
            Assert(partialPreview.BookmarkCount == 2 && partialPreview.HistoryCount == 0 &&
                partialPreview.Warnings.Count == 1, "A busy history database removed the available bookmark preview.");
        }

        string session = Path.Combine(root, "sessionstore.json");
        File.WriteAllText(session,
            "{\"cookies\":[{\"host\":\"mail.example\",\"value\":\"secret-token\"}]," +
            "\"windows\":[{\"tabs\":[{\"index\":1,\"entries\":[" +
            "{\"title\":\"Mail\",\"url\":\"https://mail.example/inbox\"}," +
            "{\"title\":\"Old page\",\"url\":\"https://old.example/\"}]}]}]}",
            new UTF8Encoding(false));
        BrowserMigrationProfile firefox = new BrowserMigrationProfile
        {
            Browser = "Firefox", Name = "test.default", Root = root, SessionPath = session
        };
        BrowserMigrationPlan sessionPlan = BrowserMigrationPolicy.Preview(firefox, data.Bookmarks);
        Assert(sessionPlan.Items.Count == 1 && sessionPlan.Items[0].Kind == "tab",
            "Firefox URL-only session preview did not select only the current tab entry.");
        Assert(sessionPlan.Items[0].Url == "https://mail.example/inbox",
            "Firefox session preview restored tab back-history instead of the selected entry.");
        Assert(sessionPlan.SessionBoundary.Contains("authentication tokens"),
            "Firefox session credential boundary is absent.");

        string history = Path.Combine(root, "history-export.json");
        File.WriteAllText(history,
            "[{\"title\":\"Article\",\"url\":\"https://history.example/story\"}," +
            "{\"title\":\"Unsafe\",\"url\":\"file:///private\"}]", new UTF8Encoding(false));
        BrowserMigrationProfile portable = new BrowserMigrationProfile
        {
            Browser = "Firefox", Name = "portable", Root = root, HistoryPath = history
        };
        BrowserMigrationPlan historyPlan = BrowserMigrationPolicy.Preview(portable, new List<BrowserBookmark>());
        Assert(historyPlan.HistoryCount == 1 && historyPlan.Items[0].Kind == "history",
            "Reviewed portable history JSON was not previewed safely.");
        int importedHistory = BrowserMigrationPolicy.ImportHistory(store, data, historyPlan);
        Assert(importedHistory == 1 && data.History.Any(item => item.Url == "https://history.example/story"),
            "One-click portable history import failed.");
        Assert(BrowserMigrationPolicy.ImportHistory(store, data, historyPlan) == 0 && data.History.Count == 1,
            "Portable history import overwrote or duplicated an existing address.");
        data.Settings.RecordHistory = false;
        Assert(BrowserMigrationPolicy.ImportHistory(store, data, historyPlan) == 0,
            "History migration bypassed the user's disabled history setting.");
    }

    private static void TestAddressSuggestionsAndSearch(string root)
    {
        BrowserDataStore store = new BrowserDataStore(root);
        BrowserProductData data = store.Load();
        store.AddHistory(data, "Ordinary", "https://ordinary.example/path", false);
        store.AddHistory(data, "Typed", "https://www.typed.example/article", true);
        store.AddBookmark(data, "Saved", "https://saved.example/bookmark");
        const string Entered = "https://start.example:8443/project?q=original#page";
        const string Reached = "https://landed.example/library";
        store.AddHistory(data, "Readable Project Title", Reached, Entered);
        store.AddHistory(data, "Invalid", "https://user:password@bad.example/");
        BrowserAddressSuggestion[] suggestions = store.GetAddressSuggestions(
            store.Load(), String.Empty, 20
        ).ToArray();
        Assert(suggestions[0].Url == Entered, "An entered URL was lost after redirect and restart.");
        Assert(suggestions[0].DisplayUrl == "start.example:8443/project",
            "Suggestions lost the port or showed the URL query or fragment.");
        Assert(suggestions.Any(item => item.Url == Reached), "Redirect destination missing from history.");
        Assert(suggestions.All(item => !item.Url.Contains("bad.example")),
            "A URL with credentials appeared in local suggestions.");
        Assert(suggestions.Any(item => item.Bookmarked && item.DisplayUrl == "saved.example/bookmark"),
            "Bookmark suggestion is absent.");
        Assert(
            store.GetAddressSuggestions(data, "typed", 20).Single().Url ==
                "https://www.typed.example/article",
            "A scheme-free host lookup didn't preserve the stored address."
        );
        Assert(store.GetAddressSuggestions(data, "readable project", 1).Single().Url == Entered,
            "Search by title lost typed-address ranking.");
        data.Settings.RecordHistory = false;
        Assert(store.GetAddressSuggestions(data, String.Empty, 20).All(item => item.Bookmarked),
            "History was shown while recording was turned off.");
        data.Settings.RecordHistory = true;
        store.ClearHistory(data);
        Assert(store.GetAddressSuggestions(data, String.Empty, 20).Single().Bookmarked,
            "Suggestions survived clearing browsing history.");
        Assert(
            BrowserSearchProviders.BuildSearchUrl("duckduckgo", "free speech") ==
                "https://duckduckgo.com/?q=free%20speech",
            "DuckDuckGo search URL is wrong."
        );
        Assert(
            BrowserSearchProviders.NormalizeKey("not-a-provider") == "brave",
            "Unknown search providers must fail to the reviewed default."
        );
        Assert(BrowserSearchProviders.All.Count() == 7, "Search provider catalogue drifted.");
        string shortcut;
        Assert(
            BrowserSearchProviders.TryBuildShortcut("@GOOGLE\twebview2 site:learn.microsoft.com & pdf", out shortcut) &&
                shortcut == "https://www.google.com/search?q=webview2%20site%3Alearn.microsoft.com%20%26%20pdf",
            "Google shortcuts must preserve operators and special characters in the query."
        );
        Assert(
            BrowserSearchProviders.TryBuildShortcut("@brave   file format  ", out shortcut) &&
                shortcut == "https://search.brave.com/search?q=file%20format",
            "Brave shortcuts must trim surrounding whitespace."
        );
        Assert(!BrowserSearchProviders.TryBuildShortcut("@google  ", out shortcut),
            "An empty search must not trigger a shortcut.");
        Assert(!BrowserSearchProviders.TryBuildShortcut("@unknown query", out shortcut),
            "Unknown shortcuts must be treated as ordinary input.");
    }

    private static void TestMicrophoneOrigins()
    {
        string origin;
        const string Telegram = "https://web.telegram.org/a/#chat";
        Assert(BrowserMediaPolicy.TryGetPromptOrigin("https://web.telegram.org", Telegram, out origin) &&
            origin == "https://web.telegram.org", "A Telegram microphone request could not be prompted.");
        Assert(!BrowserMediaPolicy.TryGetPromptOrigin("https://telegram.org", Telegram, out origin),
            "Microphone permission crossed subdomains.");
        Assert(!BrowserMediaPolicy.TryGetPromptOrigin("https://web.telegram.org:8443", Telegram, out origin),
            "Microphone permission crossed ports.");
        Assert(!BrowserMediaPolicy.TryGetPromptOrigin("http://web.telegram.org", Telegram, out origin),
            "Microphone permission accepted plaintext.");
        Assert(!BrowserMediaPolicy.TryGetPromptOrigin("https://newtab.zsec.local",
            "https://newtab.zsec.local/index.html", out origin), "An internal page could prompt for microphone.");
        Assert(!BrowserMediaPolicy.TryGetPromptOrigin("https://name:secret@web.telegram.org",
            Telegram, out origin), "A credential-bearing request could prompt for microphone.");
    }

    private static void TestNativeRequestPolicy()
    {
        const string Youtube = "https://www.youtube.com/watch?v=test";
        Assert(
            BrowserRequestPolicy.IsYoutubeAdRequest(
                Youtube,
                "https://www.youtube.com/pagead/interaction/"
            ),
            "YouTube page-ad endpoint was not classified."
        );
        Assert(
            BrowserRequestPolicy.IsYoutubeAdRequest(
                Youtube,
                "https://static.doubleclick.net/instream/ad_status.js"
            ),
            "YouTube third-party ad endpoint was not classified."
        );
        Assert(
            !BrowserRequestPolicy.IsYoutubeAdRequest(
                Youtube,
                "https://www.youtube.com/youtubei/v1/player"
            ),
            "The normal YouTube player endpoint must not be blocked."
        );
        string[] trackers = { "doubleclick.net", "tracker.example" };
        Assert(
            BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                "https://news.example/article",
                "https://ads.doubleclick.net/pixel.js",
                trackers
            ),
            "Reviewed third-party tracker was not classified."
        );
        Assert(
            !BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                "https://news.example/article",
                "https://cdn.news.example/app.js",
                trackers
            ),
            "Same-site content was incorrectly classified as a tracker."
        );
        Assert(
            !BrowserRequestPolicy.HostMatchesDomain("notdoubleclick.net", "doubleclick.net"),
            "Tracker matching crossed a DNS label boundary."
        );
    }

    private static void TestResponsiveToolbarLayout()
    {
        Assert(
            BrowserToolbarLayout.NativeGuardLabel(false, 1920) == "Native guard: Standard",
            "Wide toolbar guard label was shortened unexpectedly."
        );
        Assert(
            BrowserToolbarLayout.NativeGuardLabel(true, 960) == "Guard: Strict",
            "Compact toolbar guard label did not preserve its mode."
        );
        Assert(
            BrowserToolbarLayout.AddressWidth(1920, 610) == 1310,
            "Wide toolbar did not allocate the remaining width to the address field."
        );
        Assert(
            BrowserToolbarLayout.AddressWidth(960, 850) ==
                BrowserToolbarLayout.CompactMinimumAddressWidth,
            "Compact toolbar address field fell below its usable minimum."
        );
        Assert(
            BrowserToolbarLayout.AddressWidth(1120, 900) ==
                BrowserToolbarLayout.StandardMinimumAddressWidth,
            "Standard toolbar address field fell below its usable minimum."
        );
    }

    private sealed class FakeImportVault : IVaultService
    {
        private readonly bool unlocked;
        private int saves;
        internal readonly List<BrowserVaultEntry> Entries = new List<BrowserVaultEntry>();
        internal int FailOnSaveNumber { get; set; }

        internal FakeImportVault(bool unlockedValue) { unlocked = unlockedValue; }
        public BrowserVaultStatus GetStatus()
        {
            return new BrowserVaultStatus
            {
                IsAvailable = true, IsUnlocked = unlocked, EntryCount = Entries.Count,
                Message = unlocked ? "Unlocked" : "Locked"
            };
        }
        public IList<BrowserVaultEntry> Search(string query)
        { return Entries.Select(entry => entry.Copy()).ToList(); }
        public BrowserVaultEntry Get(string id)
        { return Entries.FirstOrDefault(entry => entry.Id == id); }
        public BrowserVaultEntry Save(BrowserVaultEntry entry)
        {
            saves++;
            if (FailOnSaveNumber > 0 && saves == FailOnSaveNumber)
                throw new InvalidOperationException("Injected import write failure.");
            BrowserVaultEntry saved = entry.Copy();
            saved.Id = Guid.NewGuid().ToString("N");
            Entries.Add(saved);
            return saved.Copy();
        }
        public void Delete(string id) { Entries.RemoveAll(entry => entry.Id == id); }
        public void Unlock() { }
        public void Lock() { }
        public string GeneratePassword(BrowserPasswordGenerationOptions options)
        { return "not-used"; }
    }
}
