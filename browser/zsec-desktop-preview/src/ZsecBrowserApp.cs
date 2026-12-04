using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web;
using System.Web.Script.Serialization;
using System.Windows.Forms;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

[assembly: AssemblyTitle("ZSEC Browser")]
[assembly: AssemblyDescription("Hardened Windows browser shell powered by Microsoft Edge WebView2")]
[assembly: AssemblyCompany("TalkToAI")]
[assembly: AssemblyProduct("ZSEC Browser")]
[assembly: AssemblyCopyright("Copyright 2026 TalkToAI")]
[assembly: AssemblyVersion("0.3.40.0")]
[assembly: AssemblyFileVersion("0.3.40.0")]
[assembly: AssemblyInformationalVersion("0.3.40-community")]

namespace TalkToAI.ZsecBrowserPreview
{
    internal static class Program
    {
        internal const string ProductName = "ZSEC Browser";
        internal const string ProductVersion = "0.3.40";
        internal const string DefaultStartPage = "https://talktoai.org/zero-browser/";
        internal const string NewTabUri = BrowserSession.NewTabUrl;

        [STAThread]
        private static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);

            try
            {
                bool runtimeNewTabTest = args.Contains("--zsec-runtime-test=new-tab", StringComparer.OrdinalIgnoreCase);
                RunBrowser(args, runtimeNewTabTest, ValidateRuntimeTestRoot(args, runtimeNewTabTest));
            }
            catch (Exception exception)
            {
                MessageBox.Show(
                    "ZSEC Browser could not start.\r\n\r\n" + exception.Message,
                    ProductName,
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
            }
        }

        private static void RunBrowser(string[] args, bool runtimeNewTabTest, string isolatedRoot)
        {
            bool explicitDestination = args.Any(value =>
                !String.IsNullOrWhiteSpace(value) && !value.StartsWith("--", StringComparison.Ordinal));
            IList<string> destinations = ResolveDestinations(args, "brave");
            bool automationEnabled = args.Contains("--enable-local-automation", StringComparer.OrdinalIgnoreCase);
            using (var launch = runtimeNewTabTest ? null : new BrowserLaunchRelay(GetProductRoot(isolatedRoot)))
            {
                if (launch != null && !launch.IsPrimary)
                {
                    if (!launch.Forward(explicitDestination ? destinations : new string[0]))
                    {
                        MessageBox.Show("ZSEC Browser is already running. Use its notification-area icon to show the window.",
                            ProductName, MessageBoxButtons.OK, MessageBoxIcon.Information);
                    }
                    return;
                }

                using (var window = new BrowserWindow(destinations[0], explicitDestination, runtimeNewTabTest,
                    destinations.Skip(1), isolatedRoot))
                {
                    if (launch != null)
                    {
                        if (window.Handle == IntPtr.Zero)
                            throw new InvalidOperationException("The browser window could not be created.");
                        launch.Start(window.QueueLaunchRequest);
                    }
                    BrowserLocalAutomationServer automation = null;
                    if (automationEnabled)
                    {
                        string token = BrowserAutomationToken.CreateSessionToken();
                        automation = new BrowserLocalAutomationServer(
                            "zsec-browser-automation-" + Process.GetCurrentProcess().Id,
                            token,
                            window.HandleAutomationRequest
                        );
                        automation.Start();
                        Console.Error.WriteLine("ZSEC_AUTOMATION_PIPE=zsec-browser-automation-" + Process.GetCurrentProcess().Id);
                        Console.Error.WriteLine("ZSEC_AUTOMATION_TOKEN=" + token);
                    }
                    try { Application.Run(window); }
                    finally { if (automation != null) automation.Dispose(); }
                }
            }
        }

        internal static string GetProductRoot(string isolatedRoot)
        {
            return isolatedRoot ?? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "TalkToAI", ProductName);
        }

        private static string ValidateRuntimeTestRoot(string[] args, bool runtimeTest)
        {
            const string prefix = "--zsec-test-root=";
            string option = args.FirstOrDefault(value => value.StartsWith(prefix, StringComparison.Ordinal));
            if (option == null) return null;
            if (!runtimeTest) throw new InvalidOperationException("Isolated profile requires the explicit runtime test mode.");
            string candidate = option.Substring(prefix.Length);
            string desktop = Path.GetFullPath(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory)).TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
            if (!Path.IsPathRooted(candidate)) throw new InvalidOperationException("Runtime test root must be absolute.");
            string full = Path.GetFullPath(candidate).TrimEnd(Path.DirectorySeparatorChar);
            if (!full.StartsWith(desktop, StringComparison.OrdinalIgnoreCase) ||
                !Path.GetFileName(full).StartsWith("zsec-browser-runtime-test-", StringComparison.Ordinal))
                throw new InvalidOperationException("Runtime test root must be a dedicated test directory beneath this user's Desktop.");
            DirectoryInfo ancestor = new DirectoryInfo(full);
            while (ancestor != null)
            {
                if (ancestor.Exists && (ancestor.Attributes & FileAttributes.ReparsePoint) != 0)
                    throw new InvalidOperationException("Runtime test root cannot traverse a reparse point.");
                ancestor = ancestor.Parent;
            }
            if (File.Exists(full) || Directory.Exists(full) && Directory.EnumerateFileSystemEntries(full).Any())
                throw new InvalidOperationException("Runtime test root must be new or empty.");
            Directory.CreateDirectory(full);
            return full;
        }

        internal static string ResolveDestination(string[] args)
        {
            return ResolveDestination(args, "brave");
        }

        internal static string ResolveDestination(string[] args, string searchEngine)
        {
            string candidate = args.FirstOrDefault(value =>
                !String.IsNullOrWhiteSpace(value) && !value.StartsWith("--", StringComparison.Ordinal)
            );
            if (String.IsNullOrWhiteSpace(candidate))
            {
                return DefaultStartPage;
            }

            candidate = candidate.Trim();
            string shortcut;
            if (BrowserSearchProviders.TryBuildShortcut(candidate, out shortcut)) return shortcut;

            Uri uri;
            if (Uri.TryCreate(candidate, UriKind.Absolute, out uri) &&
                (uri.Scheme == Uri.UriSchemeHttps || uri.Scheme == Uri.UriSchemeHttp))
            {
                return uri.AbsoluteUri;
            }

            if (!candidate.Any(Char.IsWhiteSpace) && candidate.IndexOf('.') > 0 &&
                Uri.TryCreate("https://" + candidate, UriKind.Absolute, out uri) &&
                uri.IdnHost.IndexOf('.') > 0)
            {
                return uri.AbsoluteUri;
            }

            return BrowserSearchProviders.BuildSearchUrl(searchEngine, candidate);
        }

        internal static IList<string> ResolveDestinations(string[] args, string searchEngine)
        {
            List<string> result = new List<string>();
            foreach (string candidate in args.Where(value =>
                !String.IsNullOrWhiteSpace(value) && !value.StartsWith("--", StringComparison.Ordinal)).Take(32))
            {
                string destination = ResolveDestination(new[] { candidate }, searchEngine);
                if (!result.Contains(destination, StringComparer.Ordinal)) result.Add(destination);
            }
            if (result.Count == 0) result.Add(DefaultStartPage);
            return result;
        }
    }

    internal static class ModernUi
    {
        internal static GraphicsPath RoundedRectangle(Rectangle bounds, int radius)
        {
            int diameter = Math.Max(2, radius * 2);
            GraphicsPath path = new GraphicsPath();
            path.AddArc(bounds.Left, bounds.Top, diameter, diameter, 180, 90);
            path.AddArc(bounds.Right - diameter, bounds.Top, diameter, diameter, 270, 90);
            path.AddArc(bounds.Right - diameter, bounds.Bottom - diameter, diameter, diameter, 0, 90);
            path.AddArc(bounds.Left, bounds.Bottom - diameter, diameter, diameter, 90, 90);
            path.CloseFigure();
            return path;
        }
    }

    internal sealed class RoundedSurface : Panel
    {
        internal Color CanvasColor { get; set; }
        internal Color SurfaceColor { get; set; }
        internal Color BorderColor { get; set; }
        internal Color FocusBorderColor { get; set; }
        internal bool ShowFocusCue { get; set; }
        internal int CornerRadius { get; set; }

        internal RoundedSurface()
        {
            DoubleBuffered = true;
            CanvasColor = Color.FromArgb(31, 42, 52);
            SurfaceColor = Color.FromArgb(17, 35, 44);
            BorderColor = Color.FromArgb(44, 73, 84);
            FocusBorderColor = Color.FromArgb(57, 220, 190);
            CornerRadius = 14;
            BackColor = CanvasColor;
            Padding = new Padding(14, 7, 14, 7);
        }

        protected override void OnPaintBackground(PaintEventArgs args)
        {
            args.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            args.Graphics.Clear(CanvasColor);
            Rectangle bounds = new Rectangle(1, 1, Math.Max(1, Width - 3), Math.Max(1, Height - 3));
            using (GraphicsPath path = ModernUi.RoundedRectangle(bounds, CornerRadius))
            using (SolidBrush brush = new SolidBrush(SurfaceColor))
            using (Pen pen = new Pen(ShowFocusCue ? FocusBorderColor : BorderColor, ShowFocusCue ? 1.5F : 1F))
            {
                args.Graphics.FillPath(brush, path);
                args.Graphics.DrawPath(pen, path);
            }
        }
    }

    internal sealed class AddressSuggestionsPopup : Form
    {
        internal AddressSuggestionsPopup(ListBox suggestions)
        {
            AutoScaleMode = AutoScaleMode.None;
            FormBorderStyle = FormBorderStyle.None;
            ShowInTaskbar = false;
            StartPosition = FormStartPosition.Manual;
            suggestions.Dock = DockStyle.Fill;
            Controls.Add(suggestions);
        }

        protected override bool ShowWithoutActivation { get { return true; } }

        protected override CreateParams CreateParams
        {
            get
            {
                const int NoActivate = 0x08000000;
                const int ToolWindow = 0x00000080;
                CreateParams create = base.CreateParams;
                create.ExStyle |= NoActivate | ToolWindow;
                return create;
            }
        }

        internal bool PlaceAt(Control anchor, int contentTop, int requestedHeight)
        {
            Rectangle source = anchor.RectangleToScreen(anchor.ClientRectangle);
            Rectangle workArea = Screen.FromRectangle(source).WorkingArea;
            int width = Math.Min(Math.Max(1, source.Width), workArea.Width);
            int left = Math.Max(workArea.Left, Math.Min(source.Left, workArea.Right - width));
            int top = Math.Max(contentTop, Math.Max(source.Bottom, workArea.Top));
            int height = Math.Min(requestedHeight, workArea.Bottom - top);
            if (height <= 0) return false;
            Bounds = new Rectangle(left, top, width, height);
            return true;
        }
    }

    internal sealed class DarkTabControl : TabControl
    {
        internal Color StripBackColor { get; set; }
        internal Color StripBorderColor { get; set; }
        internal Color ContentBackColor { get; set; }
        internal Color ContentBorderColor { get; set; }

        internal DarkTabControl()
        {
            StripBackColor = Color.FromArgb(10, 23, 30);
            StripBorderColor = Color.FromArgb(42, 68, 78);
            ContentBackColor = StripBackColor;
            ContentBorderColor = StripBorderColor;
            SetStyle(ControlStyles.UserPaint | ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer | ControlStyles.ResizeRedraw, true);
        }

        private int TabStripHeight
        {
            get
            {
                int bottom = 0;
                for (int index = 0; index < TabPages.Count; index++)
                {
                    bottom = Math.Max(bottom, GetTabRect(index).Bottom);
                }
                if (bottom > 0) return Math.Min(ClientSize.Height, bottom + 2);
                return Math.Min(ClientSize.Height, Math.Max(ItemSize.Height + 4, DisplayRectangle.Top));
            }
        }

        private void PaintTabStrip(Graphics graphics)
        {
            int height = TabStripHeight;
            if (height <= 0 || ClientSize.Width <= 0) return;
            using (SolidBrush background = new SolidBrush(StripBackColor))
            using (Pen border = new Pen(StripBorderColor))
            {
                graphics.FillRectangle(background, 0, 0, ClientSize.Width, height);
                graphics.DrawLine(border, 0, height - 1, ClientSize.Width, height - 1);
            }
            for (int index = 0; index < TabPages.Count; index++)
            {
                Rectangle bounds = GetTabRect(index);
                OnDrawItem(new DrawItemEventArgs(
                    graphics,
                    Font,
                    bounds,
                    index,
                    index == SelectedIndex ? DrawItemState.Selected : DrawItemState.Default,
                    ForeColor,
                    StripBackColor
                ));
            }
        }

        private void PaintContentFrame(Graphics graphics)
        {
            Rectangle content = DisplayRectangle;
            if (content.Width <= 0 || content.Height <= 0) return;

            // Cover the native TabControl frame without painting over the hosted
            // WebView. This prevents a system black edge leaking into a themed
            // window while retaining a visible surface boundary.
            using (SolidBrush background = new SolidBrush(ContentBackColor))
            using (Pen border = new Pen(ContentBorderColor, 1F))
            {
                int stripHeight = TabStripHeight;
                if (content.Left > 0)
                    graphics.FillRectangle(background, 0, stripHeight, content.Left, ClientSize.Height - stripHeight);
                if (content.Right < ClientSize.Width)
                    graphics.FillRectangle(background, content.Right, stripHeight, ClientSize.Width - content.Right, ClientSize.Height - stripHeight);
                if (content.Bottom < ClientSize.Height)
                    graphics.FillRectangle(background, 0, content.Bottom, ClientSize.Width, ClientSize.Height - content.Bottom);
                graphics.DrawRectangle(border, content.Left, content.Top, Math.Max(0, content.Width - 1), Math.Max(0, content.Height - 1));
            }
        }

        protected override void OnPaint(PaintEventArgs args)
        {
            // Paint the header and frame in WinForms' buffer before either is displayed.
            if (args.ClipRectangle.Top < TabStripHeight) PaintTabStrip(args.Graphics);
            PaintContentFrame(args.Graphics);
        }
    }

    internal sealed class ModernToolStripRenderer : ToolStripProfessionalRenderer
    {
        private readonly Color hoverColor;
        private readonly Color pressedColor;
        private readonly Color separatorColor;

        internal ModernToolStripRenderer(Color hover, Color pressed, Color separator)
            : base(new ProfessionalColorTable())
        {
            hoverColor = hover;
            pressedColor = pressed;
            separatorColor = separator;
            RoundedEdges = false;
        }

        protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs args)
        {
            using (SolidBrush background = new SolidBrush(args.ToolStrip.BackColor))
            {
                args.Graphics.FillRectangle(background, args.AffectedBounds);
            }
        }

        protected override void OnRenderToolStripBorder(ToolStripRenderEventArgs args)
        {
        }

        protected override void OnRenderSeparator(ToolStripSeparatorRenderEventArgs args)
        {
            int centre = args.Item.ContentRectangle.Left + args.Item.ContentRectangle.Width / 2;
            using (Pen separator = new Pen(separatorColor, 1F))
            {
                if (args.Vertical)
                    args.Graphics.DrawLine(separator, centre, 7, centre, Math.Max(7, args.Item.Height - 8));
                else
                    args.Graphics.DrawLine(separator, 8, args.Item.Height / 2, Math.Max(8, args.Item.Width - 9), args.Item.Height / 2);
            }
        }

        protected override void OnRenderButtonBackground(ToolStripItemRenderEventArgs args)
        {
            ToolStripButton button = args.Item as ToolStripButton;
            if (button == null || (!button.Selected && !button.Pressed && !button.Checked))
            {
                return;
            }

            Rectangle bounds = new Rectangle(2, 3, Math.Max(1, button.Width - 5), Math.Max(1, button.Height - 7));
            using (GraphicsPath path = ModernUi.RoundedRectangle(bounds, 8))
            using (SolidBrush brush = new SolidBrush(button.Pressed || button.Checked ? pressedColor : hoverColor))
            {
                args.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                args.Graphics.FillPath(brush, path);
            }
        }
    }

    internal sealed class RoundedActionButton : Button
    {
        private bool hovered;
        private bool pressed;

        internal Color SurfaceColor { get; set; }
        internal Color CanvasColor { get; set; }
        internal Color HoverColor { get; set; }
        internal Color PressedColor { get; set; }
        internal Color BorderColor { get; set; }
        internal Color FocusBorderColor { get; set; }
        internal int CornerRadius { get; set; }

        internal RoundedActionButton()
        {
            SetStyle(
                ControlStyles.UserPaint |
                ControlStyles.AllPaintingInWmPaint |
                ControlStyles.OptimizedDoubleBuffer |
                ControlStyles.ResizeRedraw,
                true
            );
            FlatStyle = FlatStyle.Flat;
            FlatAppearance.BorderSize = 0;
            CanvasColor = Color.FromArgb(24, 32, 40);
            SurfaceColor = Color.FromArgb(15, 34, 43);
            HoverColor = Color.FromArgb(24, 52, 63);
            PressedColor = Color.FromArgb(30, 74, 83);
            BorderColor = Color.FromArgb(42, 75, 88);
            FocusBorderColor = Color.FromArgb(57, 220, 190);
            CornerRadius = 10;
            Cursor = Cursors.Hand;
            TabStop = true;
            BackColor = CanvasColor;
        }

        protected override void OnMouseEnter(EventArgs args)
        {
            hovered = true;
            Invalidate();
            base.OnMouseEnter(args);
        }

        protected override void OnMouseLeave(EventArgs args)
        {
            hovered = false;
            pressed = false;
            Invalidate();
            base.OnMouseLeave(args);
        }

        protected override void OnMouseDown(MouseEventArgs args)
        {
            if (args.Button == MouseButtons.Left) pressed = true;
            Invalidate();
            base.OnMouseDown(args);
        }

        protected override void OnMouseUp(MouseEventArgs args)
        {
            pressed = false;
            Invalidate();
            base.OnMouseUp(args);
        }

        protected override void OnPaint(PaintEventArgs args)
        {
            args.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            args.Graphics.Clear(CanvasColor);
            Rectangle bounds = new Rectangle(1, 1, Math.Max(1, Width - 3), Math.Max(1, Height - 3));
            Color fill = pressed ? PressedColor : hovered ? HoverColor : SurfaceColor;
            using (GraphicsPath path = ModernUi.RoundedRectangle(bounds, CornerRadius))
            using (SolidBrush brush = new SolidBrush(fill))
            using (Pen border = new Pen(Focused ? FocusBorderColor : BorderColor, Focused ? 1.5F : 1F))
            {
                args.Graphics.FillPath(brush, path);
                args.Graphics.DrawPath(border, path);
            }
            if (Text == "+")
            {
                float x = (Width - 1) / 2F;
                float y = (Height - 1) / 2F;
                float arm = Math.Min(Width, Height) / 6F;
                using (Pen symbol = new Pen(Enabled ? ForeColor : SystemColors.GrayText, 2F))
                {
                    args.Graphics.DrawLine(symbol, x - arm, y, x + arm, y);
                    args.Graphics.DrawLine(symbol, x, y - arm, x, y + arm);
                }
            }
            else
            {
                TextRenderer.DrawText(
                    args.Graphics,
                    Text,
                    Font,
                    ClientRectangle,
                    ForeColor,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix
                );
            }
        }
    }

    internal sealed class ProtectionPulse : Control
    {
        private readonly System.Windows.Forms.Timer timer;
        private int phase;
        private bool active;

        internal ProtectionPulse()
        {
            SetStyle(ControlStyles.SupportsTransparentBackColor, true);
            DoubleBuffered = true;
            Size = new Size(34, 34);
            BackColor = Color.Transparent;
            AccessibleName = "Protected navigation activity";
            timer = new System.Windows.Forms.Timer();
            timer.Interval = 45;
            timer.Tick += delegate
            {
                phase = (phase + 12) % 360;
                Invalidate();
            };
        }

        internal bool Active
        {
            get { return active; }
            set
            {
                active = value;
                if (active && SystemInformation.IsMenuAnimationEnabled)
                {
                    timer.Start();
                }
                else
                {
                    timer.Stop();
                    phase = 0;
                }
                Invalidate();
            }
        }

        protected override void OnPaint(PaintEventArgs args)
        {
            base.OnPaint(args);
            args.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
            float wave = active
                ? (float)((Math.Sin(phase * Math.PI / 180D) + 1D) / 2D)
                : 0F;
            float haloRadius = 8F + (wave * 4F);
            PointF centre = new PointF(Width / 2F, Height / 2F);
            Color activeColour = Color.FromArgb(0, 229, 170);
            using (SolidBrush halo = new SolidBrush(Color.FromArgb((int)(28 + wave * 55), activeColour)))
            using (SolidBrush core = new SolidBrush(active ? activeColour : Color.FromArgb(65, 96, 107)))
            {
                args.Graphics.FillEllipse(
                    halo,
                    centre.X - haloRadius,
                    centre.Y - haloRadius,
                    haloRadius * 2F,
                    haloRadius * 2F
                );
                args.Graphics.FillEllipse(core, centre.X - 4F, centre.Y - 4F, 8F, 8F);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing) timer.Dispose();
            base.Dispose(disposing);
        }
    }

    internal sealed class BrowserWindow : Form
    {
        private readonly BrowserThemePalette theme;
        private readonly Color Background;
        private readonly Color PanelBackground;
        private readonly Color ElevatedSurface;
        private readonly Color HoverSurface;
        private readonly Color Foreground;
        private readonly Color Accent;
        private readonly Color AccentBlue;
        private readonly Color Muted;
        private const int DwmUseImmersiveDarkMode = 20;
        private const int DwmWindowCornerPreference = 33;
        private const int DwmRound = 2;
        private const int MaximumTabs = BrowserSession.MaximumTabs;
        private const string ExpectedShieldsExtensionId = "ddjbjhnlhapggenanpmcidieimaomiif";
        private const string ShieldsSettingsBaseUri = "chrome-extension://ddjbjhnlhapggenanpmcidieimaomiif/popup/index.html";
        private static readonly string[] ActiveHighRiskContexts =
        {
            "Script", "Document", "Stylesheet", "XmlHttpRequest", "Fetch", "WebSocket"
        };

        private readonly string initialDestination;
        private readonly IList<string> additionalDestinations;
        private readonly string applicationRoot;
        private readonly string productRoot;
        private readonly string profileRoot;
        private readonly string policyRoot;
        private readonly string extensionRoot;
        private readonly string installedExtensionRoot;
        private readonly string newTabRoot;
        private readonly string youtubeProtectionPath;
        private readonly string extensionManifestSha256;
        private readonly string youtubeProtectionSha256;
        private readonly string youtubeProtectionSource;
        private readonly HashSet<string> trackerDomains;
        private readonly HashSet<string> trackingParameters;
        private readonly string[] standardRequestFilters;
        private readonly HashSet<WebView2> requestPolicyViews = new HashSet<WebView2>();
        private readonly System.Windows.Forms.Timer blockEvidenceTimer;
        private bool repairingGmail;
        private readonly HashSet<WebView2> tabsReloadingWithoutCache = new HashSet<WebView2>();
        private readonly HashSet<WebView2> checkingGmail = new HashSet<WebView2>();
        private readonly HashSet<WebView2> gmailRetryAttempted = new HashSet<WebView2>();
        private readonly List<WebView2> browserViews;
        private readonly Dictionary<WebView2, string> youtubeScriptRegistrations;
        private sealed class AddressVisit
        {
            internal string Url;
            internal ulong? NavigationId;
        }

        private readonly Dictionary<WebView2, AddressVisit> typedNavigationPending;
        private readonly Dictionary<WebView2, string> pendingNavigations = new Dictionary<WebView2, string>();
        private readonly Dictionary<WebView2, string> lastPageAddresses = new Dictionary<WebView2, string>();
        private const int MaximumSourceCharacters = 1000000;
        private const int MaximumSourceBytes = MaximumSourceCharacters * 4 + 4;
        private readonly Dictionary<WebView2, PageSourceResponse> pageResponses =
            new Dictionary<WebView2, PageSourceResponse>();
        private sealed class PageSourceResponse
        {
            internal string Charset;
            internal Task<byte[]> Body;
        }
        private readonly BrowserSession startupSession;
        private readonly bool hasStartupAddress;
        private bool startupTabsReady;
        private bool hiddenInTray;
        private FormWindowState lastVisibleWindowState = FormWindowState.Maximized;
        private readonly DarkTabControl tabs;
        private readonly Panel tabHost;
        private readonly RoundedActionButton newTabButton;
        private readonly ToolStrip navigation;
        private readonly FlowLayoutPanel findBar;
        private readonly TextBox findBox;
        private readonly Label findResult;
        private readonly System.Windows.Forms.Timer findDelay;
        private WebView2 findView;
        private readonly RoundedSurface addressSurface;
        private readonly TextBox address;
        private readonly ListBox addressSuggestions;
        private readonly AddressSuggestionsPopup addressSuggestionPopup;
        private int addressSuggestionHeight;
        private bool updatingAddress;
        private bool addressEditing;
        private readonly SemaphoreSlim mediaPromptGate = new SemaphoreSlim(1, 1);
        private readonly HashSet<CoreWebView2PermissionKind> pendingDevices = new HashSet<CoreWebView2PermissionKind>();
        private readonly Dictionary<CoreWebView2PermissionKind, DateTime> nextDevicePrompt =
            new Dictionary<CoreWebView2PermissionKind, DateTime>();
        private readonly ToolStripControlHost addressHost;
        [Flags]
        private enum MediaAccess { None = 0, Microphone = 1, Camera = 2 }
        private readonly Dictionary<WebView2, MediaAccess> mediaAccess = new Dictionary<WebView2, MediaAccess>();
        private readonly Label mediaBadge;
        private readonly Label shieldStatus;
        private readonly Label runtimeStatus;
        private readonly ProtectionPulse protectionPulse;
        private readonly ToolStripButton highRiskButton;
        private readonly ToolStripButton shieldsButton;
        private readonly ToolStripButton downloadButton;
        private readonly BrowserDownloads downloads = new BrowserDownloads();
        private readonly Panel downloadHost = new Panel { Visible = false };
        private readonly SemaphoreSlim downloadPromptGate = new SemaphoreSlim(1, 1);
        private readonly ToolStripButton bookmarkButton;
        private readonly ToolStripButton menuButton;
        private readonly ToolStripLabel blockedLabel;
        private readonly ToolStripProgressBar navigationProgress;
        private readonly FlowLayoutPanel bookmarksBar;
        private readonly BrowserDataStore productStore;
        private readonly BrowserProductData productData;
        private readonly BrowserClosedTabs closedTabs = new BrowserClosedTabs();
        private readonly IVaultService vaultService;
        private readonly BrowserLoginAssistant loginAssistant;
        private readonly Dictionary<WebView2, string> loginRequestIds;
        private readonly BrowserCredentialRequestTracker loginRequestTracker;
        private readonly ContextMenuStrip mainMenu;
        private readonly NotifyIcon trayIcon;
        private CoreWebView2Environment environment;
        private int blockedRequestCount;
        private int nativeTrackerBlockCount;
        private int youtubeRequestBlockCount;
        private int youtubeScriptInterventionCount;
        private int trackingCleanupCount;
        private bool highRiskMode;
        private bool lastNavigationHttps;
        private bool shieldsExtensionEnabled;
        private bool dnrRuntimeVerified;
        private bool nativePolicySelfTestPassed;
        private bool nativeSubresourceRuntimeProbePassed;
        private bool youtubeScriptLoaded;
        private bool youtubeStatusRefreshActive;
        private bool runtimeUpdateAvailable;
        private bool isClosing;
        private bool signInSetupRunning;
        private bool exitRequested;
        private string productDataWarning;
        private string installedShieldsExtensionId = "unavailable";
        private string shieldsExtensionStatus = "verifying";
        private string effectiveTrackingPrevention = "unavailable";
        private Task extensionInstallTask;
        private int popupRequestCount;
        private int popupAllowedCount;
        private int popupBlockedCount;
        private DateTime lastAllowedPopupUtc = DateTime.MinValue;
        private int tabCreationFailureCount;
        private int lastSignInSetupOpenedCount;
        private int lastSignInSetupFailedCount;
        private int lastSignInSetupSkippedCount;
        private string lastSignInSetupResult = "not_run";
        private string lastTabAction = "startup";
        private string lastNewTabCommandSource = "none";
        private readonly bool runtimeNewTabTest;
        private readonly TaskCompletionSource<bool> environmentReady;
        private readonly SemaphoreSlim tabMutationGate;
        private readonly System.Windows.Forms.Timer youtubeStatusTimer;
        private readonly Dictionary<Control, bool> fullScreenControlVisibility;
        private bool isFullScreen;
        private FormBorderStyle windowedBorderStyle;
        private FormWindowState windowedState;
        private Size windowedTabItemSize;

        [DllImport("dwmapi.dll", PreserveSig = true)]
        private static extern int DwmSetWindowAttribute(
            IntPtr window,
            int attribute,
            ref int value,
            int valueSize
        );

        [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
        private static extern int SetWindowTheme(IntPtr handle, string subAppName, string subIdList);

        internal BrowserWindow(
            string destination,
            bool explicitDestination,
            bool testNewTab = false,
            IEnumerable<string> extraDestinations = null,
            string isolatedRuntimeRoot = null
        )
        {
            runtimeNewTabTest = testNewTab;
            hasStartupAddress = explicitDestination;
            additionalDestinations = (extraDestinations ?? Enumerable.Empty<string>()).Take(MaximumTabs - 1).ToList();
            applicationRoot = AppDomain.CurrentDomain.BaseDirectory;
            productRoot = Program.GetProductRoot(isolatedRuntimeRoot);
            vaultService = new BrowserVaultService(productRoot);
            productStore = new BrowserDataStore(productRoot);
            try
            {
                productData = productStore.Load();
            }
            catch (Exception exception)
            {
                productData = BrowserProductData.CreateDefault();
                productDataWarning = "Local bookmarks, history and settings could not be loaded: " +
                    exception.Message;
            }
            theme = BrowserThemePalette.Resolve(productData.Settings);
            Background = theme.Background;
            PanelBackground = theme.Panel;
            ElevatedSurface = theme.Surface;
            HoverSurface = theme.Hover;
            Foreground = theme.Foreground;
            Accent = theme.Accent;
            AccentBlue = theme.AccentSecondary;
            Muted = theme.Muted;
            BrowserDialogTheme.Configure(theme);
            loginRequestIds = new Dictionary<WebView2, string>();
            loginRequestTracker = new BrowserCredentialRequestTracker();
            loginAssistant = new BrowserLoginAssistant(
                vaultService,
                delegate { return productData.Settings; },
                delegate { productStore.Save(productData); }
            );
            initialDestination = explicitDestination
                ? destination
                : GetStartupDestination(productData.Settings);
            startupSession = !testNewTab && BrowserSession.CanSave(productData.Settings)
                ? productData.LastSession : null;
            profileRoot = Path.Combine(productRoot, "User Data");
            policyRoot = Path.Combine(applicationRoot, "policy");
            extensionRoot = Path.Combine(applicationRoot, "extension");
            installedExtensionRoot = Path.Combine(productRoot, "Browser Shields");
            newTabRoot = Path.Combine(applicationRoot, "new-tab");
            youtubeProtectionPath = Path.Combine(applicationRoot, "youtube-player-protection.js");
            extensionManifestSha256 = ComputeSha256RegularFile(
                Path.Combine(extensionRoot, "manifest.json")
            );
            youtubeProtectionSha256 = ComputeSha256RegularFile(youtubeProtectionPath);
            youtubeProtectionSource = ReadBoundedRegularText(youtubeProtectionPath, 128 * 1024);
            trackerDomains = LoadRequiredLines(Path.Combine(policyRoot, "tracker-domains.txt"));
            standardRequestFilters = BrowserRequestPolicy.StandardRequestFilters(trackerDomains);
            blockEvidenceTimer = new System.Windows.Forms.Timer { Interval = 700 };
            blockEvidenceTimer.Tick += delegate
            {
                blockEvidenceTimer.Stop();
                if (!isClosing) WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            };
            trackingParameters = LoadRequiredLines(Path.Combine(policyRoot, "tracking-parameters.txt"));
            browserViews = new List<WebView2>();
            youtubeScriptRegistrations = new Dictionary<WebView2, string>();
            typedNavigationPending = new Dictionary<WebView2, AddressVisit>();
            fullScreenControlVisibility = new Dictionary<Control, bool>();
            environmentReady = new TaskCompletionSource<bool>(
                TaskCreationOptions.RunContinuationsAsynchronously
            );
            tabMutationGate = new SemaphoreSlim(1, 1);
            highRiskMode = productData.Settings.NativeStrictMode;
            nativePolicySelfTestPassed = RunNativePolicySelfTest();
            youtubeStatusTimer = new System.Windows.Forms.Timer();
            youtubeStatusTimer.Interval = 3000;
            youtubeStatusTimer.Tick += async delegate
            {
                WebView2 current = ActiveView;
                if (current != null) await RefreshYoutubeProtectionStatusAsync(current);
            };
            youtubeStatusTimer.Start();

            Text = "ZSEC Browser";
            Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath);
            StartPosition = FormStartPosition.CenterScreen;
            WindowState = FormWindowState.Maximized;
            MinimumSize = new Size(960, 640);
            BackColor = Background;
            ForeColor = Foreground;
            KeyPreview = true;
            DoubleBuffered = true;
            AutoScaleMode = AutoScaleMode.Font;
            Font = new Font("Segoe UI", 9F);

            Panel brandBar = new Panel();
            brandBar.Dock = DockStyle.Top;
            brandBar.Height = 58;
            brandBar.BackColor = Background;

            Label brand = new Label();
            brand.Text = "ZSEC";
            brand.Font = new Font("Segoe UI Semibold", 17F, FontStyle.Bold);
            brand.ForeColor = Accent;
            brand.AutoSize = true;
            brand.Location = new Point(20, 12);
            brandBar.Controls.Add(brand);

            Label product = new Label();
            product.Text = "BROWSER";
            product.Font = new Font("Segoe UI", 11F, FontStyle.Regular);
            product.ForeColor = AccentBlue;
            product.AutoSize = true;
            product.Location = new Point(88, 20);
            brandBar.Controls.Add(product);

            Label channel = new Label();
            channel.Text = "COMMUNITY " + Program.ProductVersion;
            channel.Font = new Font("Segoe UI", 8F, FontStyle.Bold);
            channel.ForeColor = Muted;
            channel.AutoSize = true;
            channel.Location = new Point(184, 22);
            brandBar.Controls.Add(channel);

            protectionPulse = new ProtectionPulse();
            protectionPulse.Location = new Point(324, 12);
            brandBar.Controls.Add(protectionPulse);

            shieldStatus = new Label();
            shieldStatus.Text = "  SHIELDS: VERIFYING  ";
            shieldStatus.Font = new Font("Segoe UI Semibold", 9F, FontStyle.Bold);
            shieldStatus.ForeColor = Background;
            shieldStatus.BackColor = Color.FromArgb(245, 185, 66);
            shieldStatus.AutoSize = true;
            shieldStatus.Padding = new Padding(8, 6, 8, 6);
            shieldStatus.Anchor = AnchorStyles.Top | AnchorStyles.Right;
            shieldStatus.Location = new Point(ClientSize.Width - 164, 11);
            brandBar.Controls.Add(shieldStatus);
            brandBar.Resize += delegate
            {
                shieldStatus.Location = new Point(brandBar.ClientSize.Width - shieldStatus.Width - 20, 11);
            };

            navigation = new ToolStrip();
            navigation.Dock = DockStyle.Top;
            navigation.GripStyle = ToolStripGripStyle.Hidden;
            navigation.LayoutStyle = ToolStripLayoutStyle.HorizontalStackWithOverflow;
            navigation.CanOverflow = false;
            navigation.RenderMode = ToolStripRenderMode.Professional;
            navigation.Renderer = new ModernToolStripRenderer(HoverSurface, ElevatedSurface, theme.Border);
            navigation.BackColor = PanelBackground;
            navigation.ForeColor = Foreground;
            navigation.Padding = new Padding(12, 8, 12, 8);
            navigation.ImageScalingSize = new Size(20, 20);
            navigation.AutoSize = false;
            navigation.Height = 54;
            navigation.AccessibleName = "Browser navigation toolbar";

            ToolStripButton backButton = CreateButton("‹", "Back (Alt+Left)", delegate { if (ActiveView != null && ActiveView.CanGoBack) ActiveView.GoBack(); });
            ToolStripButton forwardButton = CreateButton("›", "Forward (Alt+Right)", delegate { if (ActiveView != null && ActiveView.CanGoForward) ActiveView.GoForward(); });
            ToolStripButton reloadButton = CreateButton("↻", "Reload (Ctrl+R)", delegate { if (ActiveView != null) ActiveView.Reload(); });
            ToolStripButton homeButton = CreateButton("⌂", "ZSEC home", delegate { Navigate(Program.DefaultStartPage); });

            addressSurface = new RoundedSurface();
            addressSurface.Size = new Size(660, 36);
            addressSurface.CanvasColor = PanelBackground;
            addressSurface.BackColor = PanelBackground;
            addressSurface.SurfaceColor = ElevatedSurface;
            addressSurface.BorderColor = theme.Border;
            addressSurface.FocusBorderColor = Accent;
            addressSurface.CornerRadius = 16;
            address = new TextBox();
            address.BorderStyle = BorderStyle.None;
            address.BackColor = ElevatedSurface;
            address.ForeColor = Color.FromArgb(228, 240, 244);
            address.Font = new Font("Segoe UI", 10.5F);
            address.Location = new Point(14, 9);
            address.Width = addressSurface.Width - 28;
            address.Anchor = AnchorStyles.Left | AnchorStyles.Right | AnchorStyles.Top;
            address.AccessibleName = "Address and search";
            addressSuggestions = new ListBox();
            addressSuggestions.BorderStyle = BorderStyle.FixedSingle;
            addressSuggestions.Font = address.Font;
            addressSuggestions.BackColor = ElevatedSurface;
            addressSuggestions.ForeColor = Foreground;
            addressSuggestions.IntegralHeight = false;
            addressSuggestions.TabStop = false;
            addressSuggestions.AccessibleName = "Address suggestions from local history and bookmarks";
            addressSuggestionPopup = new AddressSuggestionsPopup(addressSuggestions);
            addressSuggestions.MouseDown += delegate(object sender, MouseEventArgs args)
            {
                int index = addressSuggestions.IndexFromPoint(args.Location);
                if (args.Button == MouseButtons.Left && index >= 0)
                    NavigateFromAddress((BrowserAddressSuggestion)addressSuggestions.Items[index]);
            };
            address.KeyDown += AddressKeyDown;
            address.MouseClick += delegate
            {
                if (!addressEditing) RefreshAddressSuggestions(true);
            };
            address.TextChanged += delegate
            {
                if (updatingAddress || !address.Focused) return;
                addressEditing = true;
                RefreshAddressSuggestions(true);
            };
            address.Enter += delegate
            {
                addressSurface.ShowFocusCue = true;
                addressSurface.Invalidate();
            };
            address.Leave += delegate
            {
                addressSurface.ShowFocusCue = false;
                addressSurface.Invalidate();
            };
            address.LostFocus += delegate { CheckAddressFocus(); };
            addressSurface.Controls.Add(address);
            addressHost = new ToolStripControlHost(addressSurface);
            addressHost.BackColor = PanelBackground;
            addressHost.AutoSize = false;
            addressHost.Width = 660;
            addressHost.Height = 38;
            addressHost.Margin = new Padding(7, 0, 7, 0);

            highRiskButton = CreateButton(
                BrowserToolbarLayout.NativeGuardLabel(highRiskMode, navigation.ClientSize.Width),
                "Toggle stricter native navigation policy",
                ToggleHighRiskMode
            );
            highRiskButton.CheckOnClick = false;
            highRiskButton.Checked = highRiskMode;
            shieldsButton = CreateButton("Shields", "Open ZSEC Browser Shields controls", async delegate { await OpenShieldsSettingsAsync(); });
            downloadButton = CreateButton("↓", "Downloads (Ctrl+J)", delegate { ShowDownloads(); });
            downloadButton.Width = 52;
            downloads.Changed += OnDownloadsChanged;
            bookmarkButton = CreateButton("☆", "Bookmark this page (Ctrl+D)", AddActiveBookmark);
            menuButton = CreateButton("☰", "ZSEC Browser main menu (Alt+F)", delegate { ShowMainMenu(); });
            mainMenu = BuildMainMenu();

            navigation.Items.AddRange(new ToolStripItem[]
            {
                backButton,
                forwardButton,
                reloadButton,
                homeButton,
                addressHost,
                new ToolStripSeparator(),
                bookmarkButton,
                highRiskButton,
                shieldsButton,
                downloadButton,
                menuButton
            });
            navigation.Resize += delegate { LayoutNavigationToolbar(); };
            Shown += delegate { LayoutNavigationToolbar(); };
            navigation.ItemClicked += delegate(object sender, ToolStripItemClickedEventArgs args)
            {
                if (args.ClickedItem != addressHost) DismissAddressEdit();
            };

            tabs = new DarkTabControl();
            tabs.Dock = DockStyle.Fill;
            tabs.Font = new Font("Segoe UI Semibold", 9F);
            tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
            tabs.ItemSize = new Size(210, 36);
            tabs.SizeMode = TabSizeMode.Fixed;
            tabs.Padding = new Point(18, 5);
            tabs.HotTrack = true;
            tabs.ShowToolTips = true;
            tabs.BackColor = Background;
            tabs.ForeColor = Foreground;
            tabs.StripBackColor = Background;
            tabs.StripBorderColor = theme.Border;
            tabs.ContentBackColor = Background;
            tabs.ContentBorderColor = theme.Border;
            tabs.AccessibleName = "Open browser tabs";
            tabs.HandleCreated += delegate
            {
                SetWindowTheme(tabs.Handle, "DarkMode_Explorer", null);
            };
            tabs.DrawItem += DrawBrowserTab;
            tabs.MouseDown += BrowserTabMouseDown;
            tabs.SelectedIndexChanged += delegate
            {
                if (findView != ActiveView) CloseFindBar(false);
                UpdateAddressFromActiveView();
                UpdateWindowTitle(tabs.SelectedTab == null ? "New tab" : tabs.SelectedTab.Text);
                UpdateDownloadButton();
                if (startupTabsReady) UpdateShieldsBadge();
                PositionNewTabButton();
                WebView2 selected = ActiveView;
                QueueGmailConnectionCheck(selected);
                SetFullScreen(
                    selected != null &&
                    selected.CoreWebView2 != null &&
                    selected.CoreWebView2.ContainsFullScreenElement
                );
            };

            tabHost = new Panel();
            tabHost.Dock = DockStyle.Fill;
            tabHost.BackColor = Background;
            tabHost.Controls.Add(tabs);
            tabHost.Controls.Add(downloadHost);
            newTabButton = new RoundedActionButton();
            newTabButton.Text = "+";
            newTabButton.ForeColor = Foreground;
            newTabButton.CanvasColor = Background;
            newTabButton.BackColor = Background;
            newTabButton.SurfaceColor = PanelBackground;
            newTabButton.HoverColor = HoverSurface;
            newTabButton.PressedColor = ElevatedSurface;
            newTabButton.BorderColor = theme.Border;
            newTabButton.FocusBorderColor = Accent;
            newTabButton.Size = new Size(30, 30);
            newTabButton.AccessibleName = "New tab";
            newTabButton.AccessibleDescription = "Open a protected local new tab (Ctrl+T)";
            newTabButton.MouseDown += delegate { DismissAddressEdit(); };
            newTabButton.Click += async delegate { await CreateNewTabCommandAsync("tab_strip"); };
            tabHost.Controls.Add(newTabButton);
            newTabButton.BringToFront();
            tabHost.Resize += delegate { PositionNewTabButton(); };

            bookmarksBar = new FlowLayoutPanel();
            bookmarksBar.Dock = DockStyle.Top;
            bookmarksBar.Height = 38;
            bookmarksBar.Padding = new Padding(12, 4, 12, 3);
            bookmarksBar.WrapContents = false;
            bookmarksBar.AutoScroll = true;
            bookmarksBar.FlowDirection = FlowDirection.LeftToRight;
            bookmarksBar.BackColor = PanelBackground;
            bookmarksBar.AccessibleName = "Bookmarks bar";
            bookmarksBar.Visible = productData.Settings.ShowBookmarksBar;
            RefreshBookmarksBar();

            findBar = new FlowLayoutPanel
            {
                Dock = DockStyle.Top,
                AutoSize = true,
                Visible = false,
                WrapContents = false,
                BackColor = PanelBackground,
                Padding = new Padding(10, 2, 10, 2),
                AccessibleName = "Find in page"
            };
            findBox = new TextBox
            {
                Width = 235,
                MaxLength = 1024,
                BackColor = Background,
                ForeColor = Foreground,
                AccessibleName = "Find text"
            };
            findResult = new Label
            {
                AutoSize = true, ForeColor = Muted, Padding = new Padding(5, 6, 5, 0),
                AccessibleName = "Find match count"
            };
            var previousMatch = BrowserDialogTheme.Button("Previous", "Previous match");
            var nextMatch = BrowserDialogTheme.Button("Next", "Next match");
            var closeFind = BrowserDialogTheme.Button("Close", "Close Find");
            previousMatch.Click += delegate { MoveFind(true); };
            nextMatch.Click += delegate { MoveFind(false); };
            closeFind.Click += delegate { CloseFindBar(true); };
            findBar.Controls.AddRange(new Control[] { findBox, previousMatch, nextMatch, findResult, closeFind });
            findDelay = new System.Windows.Forms.Timer { Interval = 160 };
            findDelay.Tick += async delegate { await StartFindAsync(); };
            findBox.TextChanged += delegate
            {
                if (findView == null) return;
                findDelay.Stop();
                findDelay.Start();
            };
            findBox.KeyDown += async delegate(object sender, KeyEventArgs args)
            {
                if (args.KeyCode != Keys.Enter && args.KeyCode != Keys.Escape) return;
                args.SuppressKeyPress = true;
                args.Handled = true;
                if (args.KeyCode == Keys.Escape) CloseFindBar(true);
                else if (findDelay.Enabled) await StartFindAsync();
                else MoveFind(args.Shift);
            };

            StatusStrip status = new StatusStrip();
            status.BackColor = PanelBackground;
            status.ForeColor = Muted;
            status.RenderMode = ToolStripRenderMode.Professional;
            status.Renderer = new ModernToolStripRenderer(HoverSurface, ElevatedSurface, theme.Border);
            status.SizingGrip = false;
            runtimeStatus = new Label();
            runtimeStatus.Text = "Starting Microsoft Chromium runtime...";
            runtimeStatus.ForeColor = Muted;
            runtimeStatus.AutoSize = true;
            runtimeStatus.AccessibleName = "Browser runtime status";
            ToolStripControlHost runtimeHost = new ToolStripControlHost(runtimeStatus);
            blockedLabel = new ToolStripLabel("Native policy blocks: 0");
            blockedLabel.ForeColor = Accent;
            blockedLabel.AccessibleName = "Native policy block count";
            navigationProgress = new ToolStripProgressBar();
            navigationProgress.Style = ProgressBarStyle.Marquee;
            navigationProgress.MarqueeAnimationSpeed = 24;
            navigationProgress.Size = new Size(90, 8);
            navigationProgress.ToolTipText = "Navigation in progress";
            navigationProgress.Visible = false;
            ToolStripStatusLabel spacer = new ToolStripStatusLabel();
            spacer.Spring = true;
            status.Items.Add(runtimeHost);
            status.Items.Add(navigationProgress);
            status.Items.Add(spacer);
            status.Items.Add(blockedLabel);
            status.Items.Add(new ToolStripStatusLabel("Profile: separate app data"));

            trayIcon = new NotifyIcon();
            trayIcon.Icon = Icon;
            trayIcon.Text = "ZSEC Browser Community";
            trayIcon.ContextMenuStrip = BuildTrayMenu();
            trayIcon.Visible = productData.Settings.MinimizeToTray || productData.Settings.CloseToTray;
            trayIcon.DoubleClick += delegate { RestoreFromTray(); };

            Controls.Add(tabHost);
            Controls.Add(status);
            Controls.Add(findBar);
            Controls.Add(bookmarksBar);
            Controls.Add(navigation);
            Controls.Add(brandBar);
            mediaBadge = new Label();
            mediaBadge.AutoSize = true;
            mediaBadge.Font = new Font("Segoe UI Semibold", 9F, FontStyle.Bold);
            mediaBadge.Padding = new Padding(9, 5, 9, 5);
            mediaBadge.BackColor = Color.FromArgb(145, 27, 44);
            mediaBadge.ForeColor = Color.White;
            mediaBadge.AccessibleRole = AccessibleRole.Indicator;
            mediaBadge.AccessibleDescription = "Camera or microphone permission granted in this window";
            mediaBadge.Visible = false;
            Controls.Add(mediaBadge);
            mediaBadge.BringToFront();
            Resize += delegate { PositionMediaBadge(); };
            shieldStatus.LocationChanged += delegate { PositionMediaBadge(); };
            shieldStatus.SizeChanged += delegate { PositionMediaBadge(); };

            Load += InitializeBrowserAsync;
            Resize += BrowserWindowResize;
            LocationChanged += delegate { PositionAddressSuggestions(); };
            navigation.SizeChanged += delegate { PositionAddressSuggestions(); };
            Deactivate += delegate { addressSuggestionPopup.Hide(); };
            FormClosing += BrowserWindowClosing;
            FormClosed += DisposeBrowserViews;
            KeyDown += BrowserKeyDown;
            WriteStartupStage("window_constructed");
        }

        private WebView2 ActiveView
        {
            get
            {
                if (tabs.SelectedTab == null || tabs.SelectedTab.Controls.Count == 0)
                {
                    return null;
                }
                return tabs.SelectedTab.Controls[0] as WebView2;
            }
        }

        internal bool QueueLaunchRequest(string[] urls)
        {
            if (!IsHandleCreated || IsDisposed || isClosing) return false;
            try
            {
                BeginInvoke(new Action(async delegate
                {
                    if (isClosing) return;
                    RestoreFromTray();
                    if (urls.Length == 0) return;

                    try
                    {
                        await environmentReady.Task;
                        if (isClosing) return;
                        await tabMutationGate.WaitAsync();
                        try
                        {
                            foreach (string url in urls)
                            {
                                if (isClosing) return;
                                if (ReuseOpenTab(url, true)) continue;
                                if (tabs.TabPages.Count >= MaximumTabs)
                                {
                                    runtimeStatus.Text = "Close a tab before opening another link.";
                                    return;
                                }
                                await CreateTab(url, true);
                            }
                        }
                        finally { tabMutationGate.Release(); }
                    }
                    catch (Exception exception) when (exception is COMException ||
                        exception is InvalidOperationException || exception is OperationCanceledException)
                    {
                        if (!isClosing) runtimeStatus.Text = "Could not open the incoming link.";
                    }
                }));
                return true;
            }
            catch (InvalidOperationException) { return false; }
        }

        private bool ReuseOpenTab(string url, bool select)
        {
            WebView2 existing = browserViews.FirstOrDefault(view =>
                !IsPrivateView(view) &&
                (String.Equals(view.Source?.AbsoluteUri, url, StringComparison.Ordinal) ||
                    (pendingNavigations.TryGetValue(view, out string pending) &&
                        String.Equals(pending, url, StringComparison.Ordinal))));
            if (!(existing?.Parent is TabPage page)) return false;
            if (select) tabs.SelectedTab = page;
            return true;
        }

        internal BrowserAutomationResponse HandleAutomationRequest(BrowserAutomationRequest request)
        {
            if (InvokeRequired)
            {
                return (BrowserAutomationResponse)Invoke(
                    new Func<BrowserAutomationRequest, BrowserAutomationResponse>(HandleAutomationRequest),
                    request
                );
            }

            WebView2 activeView = ActiveView;
            bool runtimeReady = environment != null &&
                activeView != null && activeView.CoreWebView2 != null;
            BrowserAutomationResponse response = new BrowserAutomationResponse
            {
                Ok = true,
                Version = Program.ProductVersion,
                TabCount = tabs.TabPages.Count,
                ActiveTab = tabs.SelectedIndex,
                WindowVisible = Visible && WindowState != FormWindowState.Minimized,
                AutomationEnabled = true,
                RuntimeReady = runtimeReady
            };
            if (request.Command == "ping" || request.Command == "get_state") return response;
            if (request.Command == "activate")
            {
                RestoreFromTray();
                Activate();
                return response;
            }

            string normalized;
            if (!BrowserLocalAutomationPolicy.TryNormalizeUrl(request.Url, out normalized))
                return new BrowserAutomationResponse { Ok = false, Error = "invalid_url", AutomationEnabled = true };

            if (request.Command == "open_url")
            {
                if (!runtimeReady)
                    return new BrowserAutomationResponse
                    {
                        Ok = false,
                        Error = "runtime_not_ready",
                        AutomationEnabled = true,
                        RuntimeReady = false
                    };
                NavigateView(activeView, normalized);
                activeView.Focus();
            }
            else if (request.Command == "open_tab")
            {
                if (environment == null)
                    return new BrowserAutomationResponse
                    {
                        Ok = false,
                        Error = "runtime_not_ready",
                        AutomationEnabled = true,
                        RuntimeReady = false
                    };
                if (tabs.TabPages.Count >= MaximumTabs)
                    return new BrowserAutomationResponse { Ok = false, Error = "tab_limit", AutomationEnabled = true };
                BeginInvoke(new Action(async delegate { await CreateTab(normalized, true); }));
            }
            return response;
        }

        protected override void OnHandleCreated(EventArgs args)
        {
            base.OnHandleCreated(args);
            WriteStartupStage("window_handle_created");
            try
            {
                int darkMode = 1;
                DwmSetWindowAttribute(Handle, DwmUseImmersiveDarkMode, ref darkMode, sizeof(int));
                int cornerPreference = DwmRound;
                DwmSetWindowAttribute(Handle, DwmWindowCornerPreference, ref cornerPreference, sizeof(int));
            }
            catch (DllNotFoundException)
            {
            }
            catch (EntryPointNotFoundException)
            {
            }
        }

        private ToolStripButton CreateButton(string text, string toolTip, EventHandler handler)
        {
            ToolStripButton button = new ToolStripButton(text);
            button.DisplayStyle = ToolStripItemDisplayStyle.Text;
            button.ForeColor = Foreground;
            button.Font = new Font("Segoe UI Symbol", text.Length <= 2 ? 14F : 9F, FontStyle.Bold);
            button.AutoSize = false;
            button.Size = new Size(text.Length > 2 ? ToolbarTextButtonWidth(button) : 42, 34);
            button.Margin = new Padding(2, 0, 2, 0);
            button.ToolTipText = toolTip;
            button.AccessibleName = toolTip;
            button.Click += handler;
            return button;
        }

        private static int ToolbarTextButtonWidth(ToolStripButton button)
        {
            Size measured = TextRenderer.MeasureText(
                button.Text,
                button.Font,
                Size.Empty,
                TextFormatFlags.NoPadding | TextFormatFlags.SingleLine
            );
            return Math.Max(72, measured.Width + 24);
        }

        private void LayoutNavigationToolbar()
        {
            if (navigation == null || addressHost == null || highRiskButton == null) return;

            navigation.SuspendLayout();
            try
            {
                int width = navigation.ClientSize.Width;
                highRiskButton.Text = BrowserToolbarLayout.NativeGuardLabel(highRiskMode, width);
                highRiskButton.Width = ToolbarTextButtonWidth(highRiskButton);
                shieldsButton.Width = ToolbarTextButtonWidth(shieldsButton);

                // Allow for the ToolStrip's own layout insets after DPI scaling.
                int fixedWidth = navigation.Padding.Horizontal + addressHost.Margin.Horizontal + 12;
                foreach (ToolStripItem item in navigation.Items)
                {
                    if (item != addressHost) fixedWidth += item.Width + item.Margin.Horizontal;
                }
                int addressWidth = BrowserToolbarLayout.AddressWidth(width, fixedWidth);
                addressHost.Width = addressWidth;
                addressSurface.Width = addressWidth;
            }
            finally { navigation.ResumeLayout(true); }
        }

        private ContextMenuStrip BuildMainMenu()
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            ApplyMenuTheme(menu);
            menu.ShowImageMargin = false;
            menu.Font = new Font("Segoe UI", 9.5F);
            menu.AccessibleName = "ZSEC Browser main menu";
            ToolStripMenuItem status = new ToolStripMenuItem("Protection status: starting");
            status.Enabled = false;
            status.Tag = "protection_status";
            menu.Items.Add(status);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(MenuItem("New tab", "Ctrl+T", async delegate { await CreateNewTabCommandAsync("main_menu"); }));
            menu.Items.Add(MenuItem("New private tab", "Ctrl+Shift+N", async delegate
            {
                await CreateNewTabCommandAsync("main_menu_private", privateMode: true);
            }));
            menu.Items.Add(MenuItem("Search open tabs", "Ctrl+Shift+A", delegate { SearchOpenTabs(); }));
            var mute = MenuItem("Mute tab", "", delegate { ToggleTabAudio(ActiveView); });
            menu.Items.Add(mute);
            menu.Opening += delegate { SetMuteMenuState(mute, ActiveView); };
            menu.Items.Add(MenuItem("Duplicate this tab", "", async delegate { await DuplicateActiveTabAsync(); }));
            menu.Items.Add(MenuItem("Reopen closed tab", "Ctrl+Shift+T", async delegate { await ReopenClosedTabAsync(); }));
            menu.Items.Add(MenuItem("Bookmark this page", "Ctrl+D", AddActiveBookmark));
            menu.Items.Add(MenuItem("Find in page", "Ctrl+F", delegate { OpenFindBar(ActiveView); }));
            menu.Items.Add(MenuItem("View page source", "Ctrl+U", async delegate { await ViewPageSourceAsync(ActiveView); }));
            menu.Items.Add(MenuItem("Print page", "Ctrl+P", delegate { PrintActivePage(); }));
            menu.Items.Add(MenuItem("Reload without cache", "Ctrl+Shift+R", async delegate
            {
                await HardReloadAsync();
            }));

            var repair = MenuItem("Repair Gmail connection…", "", async delegate { await RepairGmailAsync(); });
            menu.Items.Add(repair);
            menu.Opening += delegate
            {
                repair.Visible = BrowserRequestPolicy.IsGmailInbox(ActiveView?.Source);
                repair.Enabled = !repairingGmail;
            };

            ToolStripMenuItem bookmarks = new ToolStripMenuItem("Bookmarks");
            bookmarks.DropDownItems.Add(MenuItem("Show bookmarks bar", "Ctrl+Shift+B", ToggleBookmarksBar));
            bookmarks.DropDownItems.Add(MenuItem("Bookmark manager", "Ctrl+Shift+O", delegate { ShowBookmarksManager(); }));
            bookmarks.DropDownItems.Add(new ToolStripSeparator());
            bookmarks.DropDownItems.Add(MenuItem("Import bookmarks", "", delegate { ImportBookmarks(); }));
            bookmarks.DropDownItems.Add(MenuItem("Export bookmarks", "", delegate { ExportBookmarks(); }));
            menu.Items.Add(bookmarks);
            menu.Items.Add(MenuItem("Import from another browser…", "", delegate { ShowBrowserImport(this); }));

            menu.Items.Add(MenuItem("Downloads", "Ctrl+J", delegate { ShowDownloads(); }));
            menu.Items.Add(MenuItem("Open download folder", "", delegate { OpenDownloadFolder(); }));
            menu.Items.Add(MenuItem("History", "Ctrl+H", delegate { ShowHistory(); }));
            menu.Items.Add(MenuItem("Clear browsing history", "Ctrl+Shift+Del", delegate { ClearBrowsingHistory(); }));
            menu.Items.Add(MenuItem("Passwords", "Ctrl+Shift+P", delegate { ShowPasswords(); }));
            menu.Items.Add(MenuItem("Open sign-in sites", "", async delegate
            {
                await ShowSignInSetupAssistantAsync(this);
            }));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(MenuItem("ZSEC Shields", "", async delegate { await OpenShieldsSettingsAsync(); }));
            menu.Items.Add(BuildSearchEngineMenu());
            menu.Items.Add(MenuItem("Settings", "Ctrl+,", async delegate { await ShowSettingsAsync(); }));
            var popupPermission = MenuItem("Popup permission for this site…", "", TogglePopupPermissionForActiveSite);
            menu.Items.Add(popupPermission);
            menu.Opening += delegate { popupPermission.Enabled = !IsPrivateView(ActiveView); };
            menu.Items.Add(MenuItem("Windows microphone settings", "", OpenMicrophoneSettings));
            menu.Items.Add(MenuItem("Set as default browser", "", OpenDefaultApps));
            menu.Items.Add(MenuItem("About ZSEC Browser", "", ShowAbout));
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(MenuItem("Minimize to tray", "", delegate { HideToTray(); }));
            menu.Items.Add(MenuItem("Exit ZSEC Browser", "", delegate { ExitBrowser(); }));
            return menu;
        }

        private ToolStripMenuItem BuildSearchEngineMenu()
        {
            var menu = new ToolStripMenuItem("Address bar search");
            foreach (BrowserSearchProvider provider in BrowserSearchProviders.All)
            {
                var option = MenuItem(provider.Name, "", delegate { ChangeSearchEngine(provider.Key); });
                option.Tag = provider.Key;
                menu.DropDownItems.Add(option);
            }
            menu.DropDownOpening += delegate
            {
                string current = AddressSearchEngine(ActiveView);
                bool privateMode = IsPrivateView(ActiveView);
                foreach (ToolStripMenuItem option in menu.DropDownItems)
                {
                    option.Checked = (string)option.Tag == current;
                    option.Enabled = !privateMode;
                }
            };
            return menu;
        }

        private void ChangeSearchEngine(string key)
        {
            string previous = productData.Settings.SearchEngine;
            if (key == previous || !CanPersistProductData(true)) return;
            try
            {
                productData.Settings.SearchEngine = key;
                productStore.Save(productData);
                UpdateAddressSearchHint();
                runtimeStatus.Text = "Address bar search uses " + BrowserSearchProviders.DisplayName(key) + ".";
            }
            catch (Exception exception)
            {
                productData.Settings.SearchEngine = previous;
                ShowProductDataWriteFailure(exception);
            }
        }

        private ContextMenuStrip BuildTrayMenu()
        {
            ContextMenuStrip menu = new ContextMenuStrip();
            ApplyMenuTheme(menu);
            menu.ShowImageMargin = false;
            menu.Font = new Font("Segoe UI", 9.5F);
            menu.AccessibleName = "ZSEC Browser notification area menu";
            menu.Items.Add(MenuItem("Show ZSEC Browser", "", delegate { RestoreFromTray(); }));
            menu.Items.Add(MenuItem("Downloads", "Ctrl+J", delegate { RestoreFromTray(); ShowDownloads(); }));
            menu.Items.Add(MenuItem("New tab", "Ctrl+T", async delegate
            {
                RestoreFromTray();
                await CreateNewTabCommandAsync("tray_menu");
            }));
            ToolStripMenuItem protection = new ToolStripMenuItem("Protection status is shown in the browser window");
            protection.Enabled = false;
            menu.Items.Add(protection);
            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add(MenuItem("Settings", "Ctrl+,", async delegate
            {
                RestoreFromTray();
                await ShowSettingsAsync();
            }));
            menu.Items.Add(MenuItem("Exit ZSEC Browser", "", delegate { ExitBrowser(); }));
            return menu;
        }

        private void ApplyMenuTheme(ContextMenuStrip menu)
        {
            menu.BackColor = PanelBackground;
            menu.ForeColor = Foreground;
            menu.Renderer = new ModernToolStripRenderer(HoverSurface, ElevatedSurface, theme.Border);
        }

        private static ToolStripMenuItem MenuItem(
            string text,
            string shortcut,
            EventHandler handler
        )
        {
            ToolStripMenuItem item = new ToolStripMenuItem(text);
            item.ShowShortcutKeys = true;
            item.ShortcutKeyDisplayString = shortcut;
            item.AccessibleName = String.IsNullOrWhiteSpace(shortcut)
                ? text
                : text + " (" + shortcut + ")";
            item.Click += handler;
            return item;
        }

        private void UpdateShieldsBadge()
        {
            bool privateMode = IsPrivateView(ActiveView);
            shieldStatus.Text = privateMode ? "  PRIVATE · BRAVE SEARCH  " :
                shieldsExtensionEnabled ? "  SHIELDS: INSTALLED  " : "  NATIVE PROTECTION ACTIVE  ";
            shieldStatus.BackColor = privateMode ? AccentBlue :
                shieldsExtensionEnabled ? Accent : AccentBlue;
        }

        private void ShowMainMenu()
        {
            foreach (ToolStripItem item in mainMenu.Items)
            {
                if (String.Equals(item.Tag as string, "protection_status", StringComparison.Ordinal))
                {
                    item.Text = IsPrivateView(ActiveView) ? "Native protection active in this private tab" :
                        shieldsExtensionEnabled ? dnrRuntimeVerified
                            ? "Protection status: Shields verified in this session"
                            : "Protection status: Shields loaded; DNR probe not passed"
                        : "Protection status: Shields unavailable";
                }
            }
            mainMenu.Show(menuButton.GetCurrentParent(), new Point(menuButton.Bounds.Left, menuButton.Bounds.Bottom));
        }

        private void OpenMicrophoneSettings(object sender, EventArgs args)
        {
            try
            {
                Process.Start(new ProcessStartInfo("ms-settings:privacy-microphone") { UseShellExecute = true });
            }
            catch (Exception)
            {
                ShowBlockedNotice("Open Windows Settings > Privacy & security > Microphone.");
            }
        }

        private void OpenDefaultApps(object sender, EventArgs args)
        {
            try
            {
                Process.Start(new ProcessStartInfo
                {
                    FileName = "ms-settings:defaultapps",
                    UseShellExecute = true
                });
            }
            catch (Exception exception)
            {
                MessageBox.Show(
                    "Windows Default Apps could not be opened. Open Settings > Apps > Default apps, select ZSEC Browser, and confirm the associations you want.\r\n\r\n" + exception.Message,
                    "Set ZSEC Browser as default",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information
                );
            }
        }

        private void TogglePopupPermissionForActiveSite(object sender, EventArgs args)
        {
            WebView2 view = ActiveView;
            string origin;
            if (view == null || view.Source == null ||
                !BrowserPopupPolicy.TryNormalizeOrigin(view.Source.AbsoluteUri, out origin))
            {
                runtimeStatus.Text = "Popup permission is available only for an open HTTPS site.";
                return;
            }
            bool allowed = BrowserPopupPolicy.IsOriginAllowed(
                productData.Settings.PopupAllowedOrigins,
                origin
            );
            if (!allowed && MessageBox.Show(
                "Allow user-requested popup tabs for this exact HTTPS site? " +
                "This exact-site permission can be removed from the same menu.",
                "Allow site popups",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question
            ) != DialogResult.Yes) return;
            List<string> values = BrowserPopupPolicy.NormalizeAllowedOrigins(
                productData.Settings.PopupAllowedOrigins
            );
            values.RemoveAll(value => String.Equals(
                value,
                origin,
                StringComparison.OrdinalIgnoreCase
            ));
            if (!allowed) values.Add(origin);
            productData.Settings.PopupAllowedOrigins =
                BrowserPopupPolicy.NormalizeAllowedOrigins(values);
            productStore.Save(productData);
            runtimeStatus.Text = allowed
                ? "Popup permission removed for " + origin + "."
                : "Popup permission saved for " + origin + ".";
        }

        private void RefreshBookmarksBar()
        {
            if (bookmarksBar == null) return;
            bookmarksBar.SuspendLayout();
            try
            {
                bookmarksBar.Controls.Clear();
                foreach (BrowserBookmark bookmark in productData.Bookmarks.Take(6))
                {
                    Button button = BrowserDialogTheme.Button(
                        Truncate(bookmark.Title, 24),
                        "Open bookmark " + bookmark.Title
                    );
                    button.AutoSize = false;
                    button.Height = 28;
                    button.Width = Math.Min(180, Math.Max(86, TextRenderer.MeasureText(button.Text, Font).Width + 24));
                    button.Margin = new Padding(2, 0, 2, 0);
                    button.Tag = bookmark.Url;
                    button.Click += delegate(object sender, EventArgs args)
                    {
                        Button selected = sender as Button;
                        if (selected != null) Navigate(selected.Tag as string);
                    };
                    bookmarksBar.Controls.Add(button);
                }
                Button manage = BrowserDialogTheme.Button(
                    "Search all (" + productData.Bookmarks.Count.ToString() + ")",
                    "Search, open, import or organise all bookmarks"
                );
                manage.AutoSize = false;
                manage.Size = new Size(104, 28);
                manage.Margin = new Padding(4, 0, 2, 0);
                manage.Click += delegate { ShowBookmarksManager(); };
                bookmarksBar.Controls.Add(manage);
            }
            finally
            {
                bookmarksBar.ResumeLayout();
            }
        }

        private void AddActiveBookmark(object sender, EventArgs args)
        {
            if (!CanPersistProductData(true)) return;
            WebView2 view = ActiveView;
            if (view == null || view.Source == null || !IsAllowedWebUri(view.Source.ToString(), true))
            {
                runtimeStatus.Text = "Only HTTP or HTTPS pages can be bookmarked.";
                return;
            }
            string title = view.CoreWebView2 == null ? view.Source.Host : view.CoreWebView2.DocumentTitle;
            bool added;
            try
            {
                added = productStore.AddBookmark(productData, title, view.Source.AbsoluteUri);
            }
            catch (Exception exception)
            {
                ShowProductDataWriteFailure(exception);
                return;
            }
            RefreshBookmarksBar();
            RefreshAddressSuggestions();
            UpdateBookmarkButton();
            runtimeStatus.Text = added ? "Bookmark saved locally." : "Bookmark title updated locally.";
        }

        private void UpdateBookmarkButton()
        {
            if (bookmarkButton == null) return;
            string current = ActiveView == null || ActiveView.Source == null
                ? String.Empty
                : ActiveView.Source.AbsoluteUri;
            bool saved = productData.Bookmarks.Any(item =>
                String.Equals(item.Url, current, StringComparison.Ordinal)
            );
            bookmarkButton.Text = saved ? "★" : "☆";
            bookmarkButton.ToolTipText = saved ? "This page is bookmarked" : "Bookmark this page (Ctrl+D)";
            bookmarkButton.AccessibleName = bookmarkButton.ToolTipText;
        }

        private void ShowBookmarksManager()
        {
            if (!CanPersistProductData(true)) return;
            using (BookmarksDialog dialog = new BookmarksDialog(
                productStore,
                productData,
                delegate(string url) { Navigate(url); },
                ShowBrowserImport
            ))
            {
                dialog.ShowDialog(this);
            }
            RefreshBookmarksBar();
            RefreshAddressSuggestions();
            UpdateBookmarkButton();
        }

        private async Task ShowSignInSetupAssistantAsync(IWin32Window owner)
        {
            if (signInSetupRunning)
            {
                runtimeStatus.Text = "The sign-in site chooser is already open.";
                return;
            }
            signInSetupRunning = true;
            try
            {
                int availableSlots = Math.Max(0, MaximumTabs - tabs.TabPages.Count);
                IList<BrowserSignInCandidate> candidates =
                    BrowserSignInMigrationPolicy.DiscoverCandidates(productData, true);
                using (BrowserSignInMigrationDialog dialog = new BrowserSignInMigrationDialog(
                    candidates,
                    BrowserSignInMigrationPolicy.MaximumBatchSize
                ))
                {
                    if (dialog.ShowDialog(owner ?? this) != DialogResult.OK) return;
                    List<string> requested = dialog.SelectedOrigins
                        .Take(BrowserSignInMigrationPolicy.MaximumBatchSize)
                        .ToList();
                    if (requested.Count == 0) return;
                    if (dialog.OpenInSystemBrowser)
                    {
                        int openedExternally = 0;
                        int externalFailures = 0;
                        foreach (string origin in requested)
                        {
                            string safeOrigin;
                            if (!BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin(origin, out safeOrigin))
                                continue;
                            try
                            {
                                Process.Start(new ProcessStartInfo
                                {
                                    FileName = safeOrigin,
                                    UseShellExecute = true
                                });
                                openedExternally++;
                            }
                            catch
                            {
                                externalFailures++;
                            }
                        }
                        lastSignInSetupOpenedCount = openedExternally;
                        lastSignInSetupFailedCount = externalFailures;
                        lastSignInSetupSkippedCount = requested.Count - openedExternally - externalFailures;
                        lastSignInSetupResult = externalFailures == 0 ? "completed" : "partial";
                        lastTabAction = "sign_in_sites_opened_in_system_browser";
                        runtimeStatus.Text = openedExternally.ToString() + " sign-in site(s) opened in your Windows browser, " +
                            externalFailures.ToString() + " failed. Sessions are not shared with ZSEC.";
                        if (environment != null)
                            WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                        return;
                    }
                    if (availableSlots == 0)
                    {
                        runtimeStatus.Text = "The ZSEC tab limit is full. Choose ‘Use Windows browser’ to continue sign-in outside ZSEC.";
                        return;
                    }
                    int skippedForTabLimit = Math.Max(0, requested.Count - availableSlots);
                    if (skippedForTabLimit > 0)
                        requested = requested.Take(availableSlots).ToList();
                    int opened = 0;
                    int failed = 0;
                    await tabMutationGate.WaitAsync();
                    try
                    {
                        await environmentReady.Task;
                        foreach (string origin in requested)
                        {
                            if (isClosing || tabs.TabPages.Count >= MaximumTabs) break;
                            string safeOrigin;
                            if (!BrowserSignInMigrationPolicy.TryNormalizeHttpsOrigin(origin, out safeOrigin))
                                continue;
                            try
                            {
                                await CreateTab(safeOrigin, true);
                                opened++;
                            }
                            catch
                            {
                                failed++;
                            }
                        }
                    }
                    catch
                    {
                        failed = Math.Max(failed, requested.Count - opened);
                    }
                    finally
                    {
                        tabMutationGate.Release();
                    }
                    int skipped = skippedForTabLimit + Math.Max(0, requested.Count - opened - failed);
                    lastSignInSetupOpenedCount = opened;
                    lastSignInSetupFailedCount = failed;
                    lastSignInSetupSkippedCount = skipped;
                    lastSignInSetupResult = failed == 0 && skipped == 0
                        ? "completed"
                        : opened == 0 && failed == requested.Count
                            ? "failed"
                            : "partial";
                    lastTabAction = "sign_in_setup_result_recorded";
                    if (environment != null)
                        WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                    runtimeStatus.Text = opened.ToString() + " sign-in tab(s) opened, " +
                        failed.ToString() + " failed and " + skipped.ToString() + " skipped. " +
                        "No source-browser cookies, login state or tokens were copied.";
                }
            }
            finally
            {
                signInSetupRunning = false;
            }
        }

        private void ShowBrowserImport(IWin32Window owner)
        {
            if (!CanPersistProductData(true)) return;
            using (var dialog = new BrowserMigrationDialog(productStore, productData, OpenImportedTabsAsync))
            {
                dialog.ShowDialog(owner);
            }
            RefreshBookmarksBar();
            RefreshAddressSuggestions();
            UpdateBookmarkButton();
        }

        private async Task<int> OpenImportedTabsAsync(IList<string> urls)
        {
            int opened = 0;
            if (isClosing || environment == null) return opened;
            await tabMutationGate.WaitAsync();
            try
            {
                foreach (string url in urls)
                {
                    if (isClosing || tabs.TabPages.Count >= MaximumTabs) break;
                    try
                    {
                        await CreateTab(url, opened == 0);
                        opened++;
                    }
                    catch (Exception exception) when (exception is InvalidOperationException ||
                        exception is COMException || exception is OperationCanceledException) { }
                }
            }
            finally { tabMutationGate.Release(); }
            return opened;
        }

        private void ImportBookmarks()
        {
            if (!CanPersistProductData(true)) return;
            OpenFileDialog picker = new OpenFileDialog();
            picker.Filter = "Bookmark HTML (*.html;*.htm)|*.html;*.htm|All files (*.*)|*.*";
            picker.CheckFileExists = true;
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            try
            {
                int added = productStore.ImportBookmarksHtml(productData, picker.FileName);
                RefreshBookmarksBar();
                RefreshAddressSuggestions();
                runtimeStatus.Text = added.ToString() + " bookmark(s) imported locally.";
            }
            catch (Exception exception)
            {
                MessageBox.Show(
                    "Bookmarks were not imported.\r\n\r\n" + exception.Message,
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning
                );
            }
        }

        private void ExportBookmarks()
        {
            SaveFileDialog picker = new SaveFileDialog();
            picker.Filter = "Bookmark HTML (*.html)|*.html";
            picker.FileName = "zsec-browser-bookmarks.html";
            picker.OverwritePrompt = true;
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            try
            {
                productStore.ExportBookmarksHtml(productData, picker.FileName);
                runtimeStatus.Text = "Bookmarks exported to " + picker.FileName;
            }
            catch (Exception exception)
            {
                MessageBox.Show(
                    "Bookmarks were not exported.\r\n\r\n" + exception.Message,
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning
                );
            }
        }

        private void ToggleBookmarksBar(object sender, EventArgs args)
        {
            if (!CanPersistProductData(true)) return;
            productData.Settings.ShowBookmarksBar = !productData.Settings.ShowBookmarksBar;
            bookmarksBar.Visible = productData.Settings.ShowBookmarksBar;
            try
            {
                productStore.Save(productData);
            }
            catch (Exception exception)
            {
                productData.Settings.ShowBookmarksBar = !productData.Settings.ShowBookmarksBar;
                bookmarksBar.Visible = productData.Settings.ShowBookmarksBar;
                ShowProductDataWriteFailure(exception);
            }
        }

        private void ShowHistory()
        {
            if (!CanPersistProductData(true)) return;
            using (HistoryDialog dialog = new HistoryDialog(
                productStore,
                productData,
                delegate(string url) { Navigate(url); }
            ))
            {
                dialog.ShowDialog(this);
                if (productData.History.Count == 0) closedTabs.Clear();
            }
        }

        private void ClearBrowsingHistory()
        {
            if (!CanPersistProductData(true)) return;
            DialogResult answer = MessageBox.Show(
                "Clear all locally stored ZSEC Browser history? Bookmarks are preserved.",
                "Clear browsing history",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Warning,
                MessageBoxDefaultButton.Button2
            );
            if (answer != DialogResult.Yes) return;
            try
            {
                productStore.ClearHistory(productData);
                closedTabs.Clear();
                RefreshAddressSuggestions();
                runtimeStatus.Text = "Local browsing history cleared.";
            }
            catch (Exception exception)
            {
                ShowProductDataWriteFailure(exception);
            }
        }

        private async Task ShowSettingsAsync()
        {
            BrowserRuntimeSnapshot snapshot = new BrowserRuntimeSnapshot
            {
                RuntimeVersion = environment == null
                    ? "not initialized"
                    : CoreWebView2Environment.GetAvailableBrowserVersionString(),
                ShieldsExtensionLoaded = shieldsExtensionEnabled,
                DnrProbePassed = dnrRuntimeVerified,
                TrackingPrevention = effectiveTrackingPrevention,
                RuntimeUpdateAvailable = runtimeUpdateAvailable
            };
            using (SettingsDialog dialog = new SettingsDialog(productData.Settings, snapshot))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                if (!CanPersistProductData(true))
                {
                    if (dialog.OpenShieldsRequested) await OpenShieldsSettingsAsync();
                    return;
                }
                BrowserSettings previous = productData.Settings;
                try
                {
                    productData.Settings = dialog.Result;
                    productStore.Save(productData);
                    ApplyProductSettings();
                    bool themeChanged =
                        !String.Equals(previous.Theme, productData.Settings.Theme, StringComparison.Ordinal) ||
                        !String.Equals(previous.AccentColor, productData.Settings.AccentColor, StringComparison.Ordinal);
                    if (themeChanged)
                    {
                        runtimeStatus.Text = "Theme saved · restart ZSEC Browser to recolour every open native surface.";
                    }
                    if (previous.BlockYoutubeAds != productData.Settings.BlockYoutubeAds)
                    {
                        await ApplyYoutubeProtectionSettingAsync();
                    }
                    if (dialog.ClearHistoryRequested)
                    {
                        productStore.ClearHistory(productData);
                        closedTabs.Clear();
                        RefreshAddressSuggestions();
                    }
                }
                catch (Exception exception)
                {
                    productData.Settings = previous;
                    ApplyProductSettings();
                    ShowProductDataWriteFailure(exception);
                    return;
                }
                if (dialog.OpenPasswordsRequested)
                {
                    ShowPasswords();
                    return;
                }
                if (dialog.OpenShieldsRequested) await OpenShieldsSettingsAsync();
            }
        }

        private void ShowPasswords()
        {
            using (BrowserVaultDialog dialog = new BrowserVaultDialog(
                vaultService,
                new WindowsBrowserClipboard()
            ))
            {
                dialog.ShowDialog(this);
            }
        }

        private bool CanPersistProductData(bool notify)
        {
            if (String.IsNullOrWhiteSpace(productDataWarning)) return true;
            runtimeStatus.Text = Truncate(productDataWarning, 140);
            if (notify)
            {
                MessageBox.Show(
                    productDataWarning +
                        "\r\n\r\nZSEC preserved the existing data file and will not overwrite it during this session.",
                    "ZSEC Browser local data",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning
                );
            }
            return false;
        }

        private void ShowProductDataWriteFailure(Exception exception)
        {
            MessageBox.Show(
                "The local browser-data change was not saved.\r\n\r\n" + exception.Message,
                "ZSEC Browser local data",
                MessageBoxButtons.OK,
                MessageBoxIcon.Warning
            );
        }

        private void ApplyProductSettings()
        {
            ApplyNativeRequestMode(productData.Settings.NativeStrictMode);
            if (!CanRememberClosedTabs) closedTabs.Clear();
            LayoutNavigationToolbar();
            highRiskButton.Checked = highRiskMode;
            highRiskButton.BackColor = highRiskMode ? Color.FromArgb(210, 74, 54) : PanelBackground;
            bookmarksBar.Visible = productData.Settings.ShowBookmarksBar;
            trayIcon.Visible = productData.Settings.MinimizeToTray || productData.Settings.CloseToTray;
            ApplyLoginAssistantSettings();
            UpdateAddressSearchHint();
            RefreshBookmarksBar();
            if (environment != null)
            {
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            }
        }

        private async Task ApplyYoutubeProtectionSettingAsync()
        {
            foreach (WebView2 view in browserViews.ToArray())
            {
                if (view == null || view.CoreWebView2 == null) continue;
                string registration;
                if (productData.Settings.BlockYoutubeAds &&
                    !youtubeScriptRegistrations.ContainsKey(view))
                {
                    registration = await view.CoreWebView2.AddScriptToExecuteOnDocumentCreatedAsync(
                        youtubeProtectionSource
                    );
                    youtubeScriptRegistrations[view] = registration;
                }
                else if (!productData.Settings.BlockYoutubeAds &&
                    youtubeScriptRegistrations.TryGetValue(view, out registration))
                {
                    view.CoreWebView2.RemoveScriptToExecuteOnDocumentCreated(registration);
                    youtubeScriptRegistrations.Remove(view);
                }
                if (view.Source != null && BrowserRequestPolicy.IsYoutubeSite(view.Source.Host))
                {
                    view.Reload();
                }
            }
            if (!productData.Settings.BlockYoutubeAds)
            {
                youtubeScriptLoaded = false;
                youtubeScriptInterventionCount = 0;
            }
            WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
        }

        private void BrowserWindowResize(object sender, EventArgs args)
        {
            if (Visible && WindowState != FormWindowState.Minimized)
                lastVisibleWindowState = WindowState;
            if (WindowState == FormWindowState.Minimized && productData.Settings.MinimizeToTray)
            {
                BeginInvoke(new Action(delegate
                {
                    if (Visible && WindowState == FormWindowState.Minimized) HideToTray();
                }));
            }
        }

        private void HideToTray()
        {
            if (isClosing || hiddenInTray) return;
            SaveCurrentSession();
            DismissAddressEdit();
            hiddenInTray = true;
            trayIcon.Visible = true;
            // Changing ShowInTaskbar recreates this HWND and can orphan the visible WebView.
            // A hidden top-level window already disappears from the taskbar.
            Hide();
        }

        private void RestoreFromTray()
        {
            if (isClosing) return;
            bool restoring = hiddenInTray || WindowState == FormWindowState.Minimized;
            hiddenInTray = false;
            if (restoring)
            {
                WindowState = lastVisibleWindowState;
                Show();
                LayoutNavigationToolbar();
                var view = ActiveView;
                view?.Invalidate(true);
                tabs.Invalidate();
                QueueGmailConnectionCheck(view);
            }
            Activate();
            BringToFront();
        }

        private void BrowserWindowClosing(object sender, FormClosingEventArgs args)
        {
            if (!exitRequested && args.CloseReason == CloseReason.UserClosing && productData.Settings.CloseToTray)
            {
                args.Cancel = true;
                HideToTray();
                return;
            }
            if (args.CloseReason == CloseReason.UserClosing && downloads.Count > 0 &&
                MessageBox.Show(this, "There are " + downloads.Count + " unfinished downloads. Exit and stop them?",
                    "Downloads in progress", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                    MessageBoxDefaultButton.Button2) != DialogResult.Yes)
            {
                args.Cancel = true;
                exitRequested = false;
                return;
            }
            SaveCurrentSession();
            isClosing = true;
            trayIcon.Visible = false;
            if (productData.Settings.ClearHistoryOnExit && CanPersistProductData(false))
            {
                try
                {
                    productStore.ClearHistory(productData);
                }
                catch
                {
                    // Shutdown must continue; no security state is relaxed by a history cleanup failure.
                }
            }
        }

        private void SaveCurrentSession()
        {
            if (!startupTabsReady || !CanPersistProductData(false) ||
                !BrowserSession.CanSave(productData.Settings)) return;
            productData.LastSession = new BrowserSession
            {
                Tabs = tabs.TabPages.Cast<TabPage>()
                    .Select(page =>
                    {
                        var view = page.Controls.OfType<WebView2>().FirstOrDefault();
                        return view != null && !IsPrivateView(view) &&
                            lastPageAddresses.TryGetValue(view, out string url) ? url : null;
                    }).ToList(),
                SelectedIndex = tabs.SelectedIndex
            };
            try
            {
                productStore.Save(productData);
            }
            catch (Exception exception)
            {
                runtimeStatus.Text = "The open tabs could not be saved · " + Truncate(exception.Message, 110);
            }
        }

        private void ExitBrowser()
        {
            exitRequested = true;
            Close();
        }

        private static string GetStartupDestination(BrowserSettings settings)
        {
            if (settings != null && settings.StartupMode == "new_tab") return Program.NewTabUri;
            if (settings != null && settings.StartupMode == "custom") return settings.CustomStartupUrl;
            return Program.DefaultStartPage;
        }

        private void PositionNewTabButton()
        {
            if (newTabButton == null || tabHost == null) return;
            const int gap = 6;
            const int rightMargin = 10;
            int count = tabs.TabPages.Count;
            int available = tabs.ClientSize.Width - newTabButton.Width - gap - rightMargin - 8;
            int tabWidth = Math.Max(1, Math.Min(210, available / Math.Max(1, count)));
            if (tabs.ItemSize.Width != tabWidth)
                tabs.ItemSize = new Size(tabWidth, tabs.ItemSize.Height);

            Rectangle last = count > 0 && tabs.IsHandleCreated
                ? tabs.GetTabRect(count - 1)
                : new Rectangle(4, 0, 0, tabs.ItemSize.Height);
            int rightLimit = Math.Max(gap, tabHost.ClientSize.Width - newTabButton.Width - rightMargin);
            newTabButton.Location = new Point(
                Math.Max(gap, Math.Min(last.Right + gap, rightLimit)),
                last.Top + Math.Max(0, (last.Height - newTabButton.Height) / 2)
            );
            newTabButton.BringToFront();
        }

        private void DrawBrowserTab(object sender, DrawItemEventArgs args)
        {
            if (args.Index < 0 || args.Index >= tabs.TabPages.Count) return;
            Rectangle rawBounds = tabs.GetTabRect(args.Index);
            Rectangle bounds = rawBounds;
            bounds.Inflate(-3, -3);
            if (bounds.Width < 1 || bounds.Height < 1) return;
            TabPage page = tabs.TabPages[args.Index];
            bool privateMode = IsPrivateView(page.Controls.OfType<WebView2>().FirstOrDefault());
            bool selected = args.Index == tabs.SelectedIndex;
            Color fill = selected ? ElevatedSurface : PanelBackground;
            Color foreground = selected ? Foreground : Muted;
            string audio = page.Tag as string;
            string label = (privateMode ? "Private · " : "") +
                (String.IsNullOrEmpty(audio) ? "" : audio + " | ") + page.Text;
            using (GraphicsPath path = ModernUi.RoundedRectangle(bounds, 9))
            using (SolidBrush brush = new SolidBrush(fill))
            {
                args.Graphics.SmoothingMode = SmoothingMode.AntiAlias;
                args.Graphics.FillPath(brush, path);
                if (selected)
                {
                    using (Pen accentPen = new Pen(Accent, 1.5F))
                    {
                        args.Graphics.DrawPath(accentPen, path);
                    }
                }
            }

            Rectangle closeBounds = GetTabCloseBounds(rawBounds);
            int textLeft = bounds.Left + (bounds.Width < 60 ? 2 : 10);
            int textRight = closeBounds.IsEmpty ? bounds.Right - 2 : closeBounds.Left - 4;
            Rectangle textBounds = new Rectangle(
                textLeft, bounds.Top + 2, Math.Max(1, textRight - textLeft), bounds.Height - 4
            );
            TextRenderer.DrawText(
                args.Graphics,
                label,
                tabs.Font,
                textBounds,
                foreground,
                TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis |
                TextFormatFlags.NoPrefix | TextFormatFlags.NoPadding
            );
            if (closeBounds.IsEmpty) return;
            using (Font closeFont = new Font("Segoe UI", 11F, FontStyle.Regular))
            {
                TextRenderer.DrawText(
                    args.Graphics,
                    "×",
                    closeFont,
                    closeBounds,
                    selected ? Foreground : Muted,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter | TextFormatFlags.NoPrefix
                );
            }
        }

        private static Rectangle GetTabCloseBounds(Rectangle tabBounds)
        {
            if (tabBounds.Width < 66) return Rectangle.Empty;
            return new Rectangle(tabBounds.Right - 27, tabBounds.Top + 5, 20, Math.Max(18, tabBounds.Height - 10));
        }

        private static void SetMuteMenuState(ToolStripMenuItem item, WebView2 view)
        {
            var core = view == null || view.IsDisposed ? null : view.CoreWebView2;
            item.Enabled = core != null;
            item.Text = core != null && core.IsMuted ? "Unmute tab" : "Mute tab";
        }

        private static void ToggleTabAudio(WebView2 view)
        {
            if (view != null && !view.IsDisposed && view.CoreWebView2 != null)
                view.CoreWebView2.IsMuted = !view.CoreWebView2.IsMuted;
        }

        private void ShowTabMenu(TabPage page, Point location)
        {
            var view = page.Controls.OfType<WebView2>().FirstOrDefault();
            var menu = new ContextMenuStrip();
            ApplyMenuTheme(menu);
            var item = MenuItem("Mute tab", "", delegate { ToggleTabAudio(view); });
            SetMuteMenuState(item, view);
            menu.Items.Add(item);
            var reload = MenuItem("Reload without cache", "", async delegate { await ReloadWithoutCacheAsync(view); });
            reload.Enabled = view?.CoreWebView2 != null && !tabsReloadingWithoutCache.Contains(view);
            menu.Items.Add(reload);
            var close = MenuItem("Close tab", "", delegate
            {
                int index = tabs.TabPages.IndexOf(page);
                if (index >= 0 && tabs.TabPages.Count > 1) CloseTabAt(index);
            });
            close.Enabled = tabs.TabPages.Count > 1;
            menu.Items.Add(close);
            // ToolStrip finishes dispatching the click after Closed returns.
            menu.Closed += delegate { BeginInvoke(new Action(menu.Dispose)); };
            menu.Show(tabs, location);
        }

        private void BrowserTabMouseDown(object sender, MouseEventArgs args)
        {
            for (int index = 0; index < tabs.TabPages.Count; index++)
            {
                Rectangle bounds = tabs.GetTabRect(index);
                if (!bounds.Contains(args.Location)) continue;
                DismissAddressEdit();
                if (args.Button == MouseButtons.Right)
                {
                    ShowTabMenu(tabs.TabPages[index], args.Location);
                    return;
                }
                bool closeClick = args.Button == MouseButtons.Left && GetTabCloseBounds(bounds).Contains(args.Location);
                bool middleClick = args.Button == MouseButtons.Middle && bounds.Contains(args.Location);
                if (!closeClick && !middleClick) continue;
                if (tabs.TabPages.Count == 1)
                {
                    tabs.SelectedIndex = index;
                    Navigate(Program.DefaultStartPage);
                }
                else
                {
                    CloseTabAt(index);
                }
                return;
            }
        }

        private async void InitializeBrowserAsync(object sender, EventArgs args)
        {
            try
            {
                WriteStartupStage("initialization_started");
                Directory.CreateDirectory(productRoot);
                Directory.CreateDirectory(profileRoot);
                RejectReparseDirectory(productRoot);
                RejectReparseDirectory(profileRoot);
                RejectReparseDirectory(extensionRoot);
                RejectReparseDirectory(newTabRoot);
                AssertRequiredRegularFile(Path.Combine(extensionRoot, "manifest.json"));
                StageBundledExtensionForInstall();
                AssertRequiredRegularFile(Path.Combine(newTabRoot, "index.html"));
                AssertRequiredRegularFile(youtubeProtectionPath);

                CoreWebView2EnvironmentOptions options = new CoreWebView2EnvironmentOptions();
                options.AdditionalBrowserArguments = "--enable-features=HttpsUpgrades";
                options.EnableTrackingPrevention = true;
                options.AreBrowserExtensionsEnabled = true;
                environment = await CoreWebView2Environment.CreateAsync(null, profileRoot, options);
                environment.NewBrowserVersionAvailable += delegate
                {
                    runtimeUpdateAvailable = true;
                    if (!IsDisposed && IsHandleCreated)
                    {
                        BeginInvoke(new Action(delegate
                        {
                            runtimeStatus.Text = "Security runtime update ready - restart ZSEC Browser";
                            WriteRuntimeEvidence(
                                CoreWebView2Environment.GetAvailableBrowserVersionString()
                            );
                        }));
                    }
                };
                WriteStartupStage("chromium_environment_ready");
                string runtimeVersion = CoreWebView2Environment.GetAvailableBrowserVersionString();
                runtimeStatus.Text = "Microsoft Chromium runtime " + runtimeVersion;
                if (startupSession != null)
                {
                    int restoreSlots = MaximumTabs - additionalDestinations.Count - (hasStartupAddress ? 1 : 0);
                    int restoreCount = Math.Min(startupSession.Tabs.Count, restoreSlots);
                    int selected = Math.Min(startupSession.SelectedIndex, restoreCount - 1);
                    for (int i = 0; i < restoreCount; i++)
                    {
                        await CreateTab(startupSession.Tabs[i], i == selected);
                    }
                    if (hasStartupAddress && !ReuseOpenTab(initialDestination, true))
                        await CreateTab(initialDestination, true);
                }
                else
                {
                    await CreateTab(initialDestination, true);
                }
                foreach (string additionalDestination in additionalDestinations)
                {
                    if (!ReuseOpenTab(additionalDestination, false)) await CreateTab(additionalDestination, false);
                }
                startupTabsReady = true;
                if (hiddenInTray) SaveCurrentSession();
                WriteStartupStage("protected_tab_ready");
                UpdateShieldsBadge();
                if (!shieldsExtensionEnabled)
                    runtimeStatus.Text = "Native protection active · Browser Shields extension unavailable";
                environmentReady.TrySetResult(true);
                if (runtimeNewTabTest)
                {
                    await CreateNewTabCommandAsync("runtime_acceptance");
                }
                ClearStartupFailureEvidence();
                WriteRuntimeEvidence(runtimeVersion);
                WriteStartupStage("runtime_evidence_ready");
                if (!String.IsNullOrWhiteSpace(productDataWarning))
                {
                    runtimeStatus.Text = Truncate(productDataWarning, 140);
                }
            }
            catch (Exception exception)
            {
                WriteStartupStage("initialization_failed:" + exception.GetType().Name);
                environmentReady.TrySetException(exception);
                WriteStartupFailureEvidence(exception);
                runtimeStatus.Text = "Protection unavailable";
                shieldStatus.Text = "  STARTUP FAILED  ";
                shieldStatus.BackColor = Color.FromArgb(232, 73, 78);
                MessageBox.Show(
                    "ZSEC Browser failed closed before navigation.\r\n\r\n" + exception.Message,
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Error
                );
                Close();
            }
        }

        private void ClearStartupFailureEvidence()
        {
            string path = Path.Combine(productRoot, "startup-failure.txt");
            if (File.Exists(path)) File.Delete(path);
        }

        private void WriteStartupFailureEvidence(Exception exception)
        {
            Directory.CreateDirectory(productRoot);
            string path = Path.Combine(productRoot, "startup-failure.txt");
            string temporary = path + ".tmp-" + Guid.NewGuid().ToString("N");
            string[] lines =
            {
                "schema=zsec.browser.startup-failure.v1",
                "product=ZSEC Browser",
                "version=" + Program.ProductVersion,
                "exception_type=" + exception.GetType().FullName,
                "hresult=0x" + exception.HResult.ToString("X8"),
                "message=" + exception.Message.Replace("\r", " ").Replace("\n", " "),
                "checked_at=" + DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
            };
            File.WriteAllLines(temporary, lines, new UTF8Encoding(false));
            if (File.Exists(path)) File.Replace(temporary, path, null);
            else File.Move(temporary, path);
        }

        private static bool IsPrivateView(WebView2 view)
        {
            return view?.CreationProperties?.IsInPrivateModeEnabled == true;
        }

        private string AddressSearchEngine(WebView2 view)
        {
            return IsPrivateView(view) ? "brave" : productData.Settings.SearchEngine;
        }

        private void UpdateAddressSearchHint()
        {
            address.AccessibleDescription = "Search with " +
                BrowserSearchProviders.DisplayName(AddressSearchEngine(ActiveView)) +
                ". Type @google or @brave, followed by a space and your search, to choose a search engine.";
        }

        private async Task<WebView2> CreateTab(
            string destination,
            bool select,
            bool navigate = true,
            bool deferRequestPolicy = false,
            bool allowShieldsSettings = false,
            bool privateMode = false
        )
        {
            if (environment == null)
            {
                RecordTabCreationFailure("runtime_not_ready");
                throw new InvalidOperationException("The Microsoft Chromium runtime is still starting.");
            }
            if (tabs.TabPages.Count >= MaximumTabs)
            {
                RecordTabCreationFailure("tab_limit_rejected");
                throw new InvalidOperationException("The 32-tab safety limit has been reached.");
            }

            TabPage page = new TabPage("New tab");
            page.BackColor = Background;
            WebView2 view = new WebView2();
            view.Dock = DockStyle.Fill;
            view.BackColor = Background;
            view.DefaultBackgroundColor = Background;
            view.CreationProperties = new CoreWebView2CreationProperties { IsInPrivateModeEnabled = privateMode };
            page.Controls.Add(view);
            tabs.TabPages.Add(page);
            browserViews.Add(view);
            PositionNewTabButton();
            if (select)
            {
                tabs.SelectedTab = page;
            }

            try
            {
                await view.EnsureCoreWebView2Async(environment);
                if (view.CoreWebView2.Profile.IsInPrivateModeEnabled != privateMode)
                    throw new InvalidOperationException("Microsoft Chromium could not start the requested browsing mode.");
                if (isClosing)
                {
                    throw new OperationCanceledException("The browser window is closing.");
                }
                await ConfigureWebViewAsync(view, page, allowShieldsSettings);
                if (isClosing)
                {
                    throw new OperationCanceledException("The browser window is closing.");
                }
                if (!deferRequestPolicy) AttachRequestPolicy(view);
                if (navigate) NavigateView(view, destination);
                lastTabAction = "opened";
                return view;
            }
            catch
            {
                RecordTabCreationFailure("open_failed");
                ReleaseLoginRequest(view);
                browserViews.Remove(view);
                tabs.TabPages.Remove(page);
                PositionNewTabButton();
                view.Dispose();
                page.Dispose();
                throw;
            }
        }

        private async Task CreateNewTabCommandAsync(string source, bool privateMode = false)
        {
            WebView2 createdView = null;
            TabPage previousTab = null;
            await tabMutationGate.WaitAsync();
            try
            {
                if (isClosing) return;
                previousTab = tabs.SelectedTab;
                newTabButton.Enabled = false;
                runtimeStatus.Text = "Preparing protected tab...";
                protectionPulse.Active = true;
                await environmentReady.Task;
                createdView = await CreateTab(Program.DefaultStartPage, true, navigate: false, privateMode: privateMode);
                await NavigateUriAndWaitAsync(
                    createdView,
                    Program.NewTabUri,
                    "The packaged protected new tab"
                );
                address.Clear();
                address.Focus();
                lastTabAction = "new_tab_ready";
                lastNewTabCommandSource = source;
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            }
            catch (Exception exception)
            {
                RollBackFailedTab(createdView, previousTab);
                if (createdView != null) RecordTabCreationFailure("new_tab_navigation_failed");
                if (environment != null)
                {
                    WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                }
                navigationProgress.Visible = false;
                protectionPulse.Active = false;
                runtimeStatus.Text = "New tab failed safely";
                if (!isClosing)
                {
                    MessageBox.Show(
                        "ZSEC Browser could not open the new tab.\r\n\r\n" + exception.Message,
                        "ZSEC Browser",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning
                    );
                }
            }
            finally
            {
                if (!IsDisposed) newTabButton.Enabled = true;
                tabMutationGate.Release();
            }
        }

        private async Task OpenShieldsSettingsAsync()
        {
            WebView2 createdView = null;
            TabPage previousTab = null;
            await tabMutationGate.WaitAsync();
            try
            {
                if (isClosing) return;
                previousTab = tabs.SelectedTab;
                string settingsUri = BuildShieldsSettingsUri();
                runtimeStatus.Text = "Opening verified Shields controls...";
                protectionPulse.Active = true;
                await environmentReady.Task;
                createdView = await CreateTab(
                    Program.DefaultStartPage,
                    true,
                    navigate: false,
                    deferRequestPolicy: false,
                    allowShieldsSettings: true
                );
                await NavigateUriAndWaitAsync(
                    createdView,
                    settingsUri,
                    "The verified Shields controls"
                );
                lastTabAction = "shields_controls_opened";
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            }
            catch (Exception exception)
            {
                RollBackFailedTab(createdView, previousTab);
                if (createdView != null)
                {
                    RecordTabCreationFailure("shields_controls_navigation_failed");
                }
                navigationProgress.Visible = false;
                protectionPulse.Active = false;
                runtimeStatus.Text = "Shields controls failed safely";
                if (!isClosing)
                {
                    MessageBox.Show(
                        "ZSEC Browser could not open the verified Shields controls.\r\n\r\n" + exception.Message,
                        "ZSEC Browser",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning
                    );
                }
            }
            finally
            {
                tabMutationGate.Release();
            }
        }

        private static async Task NavigateUriAndWaitAsync(
            WebView2 view,
            string uri,
            string description
        )
        {
            await NavigateAndWaitAsync(
                view,
                delegate { view.CoreWebView2.Navigate(uri); },
                description
            );
        }

        private static async Task NavigateAndWaitAsync(
            WebView2 view,
            Action navigate,
            string description
        )
        {
            ulong? expectedNavigationId = null;
            bool navigationIssued = false;
            TaskCompletionSource<CoreWebView2NavigationCompletedEventArgs> completion =
                new TaskCompletionSource<CoreWebView2NavigationCompletedEventArgs>(
                    TaskCreationOptions.RunContinuationsAsynchronously
                );
            EventHandler<CoreWebView2NavigationStartingEventArgs> startingHandler = null;
            startingHandler = delegate(object sender, CoreWebView2NavigationStartingEventArgs args)
            {
                if (navigationIssued && !expectedNavigationId.HasValue)
                {
                    expectedNavigationId = args.NavigationId;
                }
            };
            EventHandler<CoreWebView2NavigationCompletedEventArgs> completedHandler = null;
            completedHandler = delegate(object sender, CoreWebView2NavigationCompletedEventArgs args)
            {
                if (expectedNavigationId.HasValue && args.NavigationId == expectedNavigationId.Value)
                {
                    completion.TrySetResult(args);
                }
            };
            view.CoreWebView2.NavigationStarting += startingHandler;
            view.CoreWebView2.NavigationCompleted += completedHandler;
            try
            {
                navigationIssued = true;
                navigate();
                Task finished = await Task.WhenAny(completion.Task, Task.Delay(TimeSpan.FromSeconds(10)));
                if (finished != completion.Task)
                {
                    throw new TimeoutException(description + " did not become ready in time.");
                }
                CoreWebView2NavigationCompletedEventArgs result = await completion.Task;
                if (!result.IsSuccess)
                {
                    throw new InvalidOperationException(
                        description + " failed to load: " + result.WebErrorStatus
                    );
                }
            }
            finally
            {
                view.CoreWebView2.NavigationStarting -= startingHandler;
                view.CoreWebView2.NavigationCompleted -= completedHandler;
            }
        }

        private void RollBackFailedTab(WebView2 view, TabPage previousTab)
        {
            if (view != null)
            {
                TabPage page = view.Parent as TabPage;
                ReleaseLoginRequest(view);
                browserViews.Remove(view);
                if (page != null && tabs.TabPages.Contains(page)) tabs.TabPages.Remove(page);
                view.Dispose();
                if (page != null) page.Dispose();
            }
            if (previousTab != null && tabs.TabPages.Contains(previousTab))
            {
                tabs.SelectedTab = previousTab;
            }
            PositionNewTabButton();
        }

        private string BuildShieldsSettingsUri()
        {
            string site = "";
            WebView2 current = ActiveView;
            Uri source;
            if (current != null && current.Source != null &&
                Uri.TryCreate(current.Source.ToString(), UriKind.Absolute, out source) &&
                (source.Scheme == Uri.UriSchemeHttps || source.Scheme == Uri.UriSchemeHttp))
            {
                site = source.Host.TrimEnd('.').ToLowerInvariant();
            }
            string query = "?surface=tab";
            if (!String.IsNullOrWhiteSpace(site)) query += "&site=" + Uri.EscapeDataString(site);
            return ShieldsSettingsBaseUri + query;
        }

        private void RecordTabCreationFailure(string action)
        {
            tabCreationFailureCount++;
            lastTabAction = action;
            if (environment != null)
            {
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            }
        }

        private async Task ConfigureWebViewAsync(
            WebView2 view,
            TabPage page,
            bool allowShieldsSettings
        )
        {
            CoreWebView2 core = view.CoreWebView2;
            EventHandler<object> updateAudio = delegate
            {
                if (page.IsDisposed || view.IsDisposed) return;
                string state = core.IsMuted ? "Muted" : core.IsDocumentPlayingAudio ? "Playing audio" : "";
                if (Equals(page.Tag, state)) return;
                page.Tag = state;
                int index = tabs.TabPages.IndexOf(page);
                if (index >= 0) tabs.Invalidate(tabs.GetTabRect(index));
            };
            core.IsMutedChanged += updateAudio;
            core.IsDocumentPlayingAudioChanged += updateAudio;
            core.SetVirtualHostNameToFolderMapping(
                "newtab.zsec.local",
                newTabRoot,
                CoreWebView2HostResourceAccessKind.DenyCors
            );
            CoreWebView2Settings settings = core.Settings;
            settings.AreHostObjectsAllowed = false;
            bool privateMode = IsPrivateView(view);
            settings.IsWebMessageEnabled = loginAssistant.Enabled && !privateMode;
            settings.IsPasswordAutosaveEnabled = false;
            settings.IsGeneralAutofillEnabled = false;
            settings.AreDefaultScriptDialogsEnabled = false;
            settings.AreDevToolsEnabled = false;
            settings.IsStatusBarEnabled = true;
            settings.AreDefaultContextMenusEnabled = true;
            core.ContextMenuRequested += delegate(object sender, CoreWebView2ContextMenuRequestedEventArgs args)
            {
                AddPageContextCommands(view, args);
            };
            core.Profile.PreferredTrackingPreventionLevel = CoreWebView2TrackingPreventionLevel.Balanced;
            effectiveTrackingPrevention = core.Profile.PreferredTrackingPreventionLevel
                .ToString()
                .ToLowerInvariant();
            await core.AddScriptToExecuteOnDocumentCreatedAsync(BrowserGmailRecovery.InstallObserver);
            if (!privateMode) await EnsureShieldsExtensionAsync(core.Profile);
            if (productData.Settings.BlockYoutubeAds)
            {
                string registration = await core.AddScriptToExecuteOnDocumentCreatedAsync(
                    youtubeProtectionSource
                );
                youtubeScriptRegistrations[view] = registration;
            }

            view.KeyDown += BrowserKeyDown;

            core.WebMessageReceived += delegate(
                object sender,
                CoreWebView2WebMessageReceivedEventArgs args
            )
            {
                HandleLoginMessage(view, args);
            };

            ulong latestNavigation = 0;
            Uri documentRequest = null;
            core.WebResourceResponseReceived += delegate(object sender, CoreWebView2WebResourceResponseReceivedEventArgs args)
            {
                if (documentRequest == null || pageResponses.ContainsKey(view) ||
                    args.Response.StatusCode < 200 || args.Response.StatusCode > 299) return;
                Uri request;
                if (!Uri.TryCreate(args.Request.Uri, UriKind.Absolute, out request) ||
                    Uri.Compare(documentRequest, request, UriComponents.HttpRequestUrl,
                        UriFormat.UriEscaped, StringComparison.Ordinal) != 0) return;
                var headers = args.Request.Headers;
                if (headers.Contains("Sec-Fetch-Dest") && headers.GetHeader("Sec-Fetch-Dest") != "document") return;
                var response = args.Response;
                if (!response.Headers.Contains("Content-Type")) return;
                System.Net.Mime.ContentType contentType;
                try { contentType = new System.Net.Mime.ContentType(response.Headers.GetHeader("Content-Type")); }
                catch (FormatException) { return; }
                catch (ArgumentException) { return; }
                string mime = contentType.MediaType.ToLowerInvariant();
                if (!mime.StartsWith("text/", StringComparison.Ordinal) &&
                    mime != "application/xhtml+xml" && mime != "application/xml") return;
                // Begin reading while WebView2 still owns the response stream.
                pageResponses[view] = new PageSourceResponse
                {
                    Charset = contentType.CharSet,
                    Body = CapturePageSourceAsync(response)
                };
            };
            view.GotFocus += delegate { DismissAddressEdit(); };
            view.Disposed += delegate
            {
                pendingNavigations.Remove(view);
                lastPageAddresses.Remove(view);
                pageResponses.Remove(view);
                gmailRetryAttempted.Remove(view);
                checkingGmail.Remove(view);
            };
            core.NavigationStarting += delegate(object sender, CoreWebView2NavigationStartingEventArgs args)
            {
                latestNavigation = args.NavigationId;
                if (findView == view) CloseFindBar(false);
                string previousLoginRequest;
                if (loginRequestIds.TryGetValue(view, out previousLoginRequest))
                    loginRequestTracker.Consume(previousLoginRequest);
                loginRequestIds.Remove(view);
                if (view == ActiveView)
                {
                    navigationProgress.Visible = true;
                    protectionPulse.Active = true;
                    runtimeStatus.Text = "Opening protected page...";
                }
                HandleNavigationStarting(view, args, allowShieldsSettings);
                if (!args.Cancel)
                {
                    pageResponses.Remove(view);
                    Uri.TryCreate(args.Uri, UriKind.Absolute, out documentRequest);
                }
                AddressVisit pending;
                if (!args.Cancel && !args.IsRedirected &&
                    typedNavigationPending.TryGetValue(view, out pending) &&
                    !pending.NavigationId.HasValue &&
                    String.Equals(pending.Url, args.Uri, StringComparison.Ordinal))
                {
                    pending.NavigationId = args.NavigationId;
                }
            };
            core.FrameNavigationStarting += delegate(object sender, CoreWebView2NavigationStartingEventArgs args)
            {
                if (allowShieldsSettings)
                {
                    if (!IsAboutBlank(args.Uri) && !IsExpectedShieldsSettingsUri(args.Uri))
                    {
                        args.Cancel = true;
                    }
                    return;
                }
                if (!IsAllowedWebUri(args.Uri, false) && !IsAboutBlank(args.Uri))
                {
                    args.Cancel = true;
                }
            };
            // ContentLoading belongs to a new document; a cancelled navigation or a
            // same-document route change must not erase the existing device warning.
            core.ContentLoading += delegate { ClearMediaAccess(view); };
            view.Disposed += delegate { ClearMediaAccess(view); };
            core.SourceChanged += delegate
            {
                if (!privateMode) lastPageAddresses[view] = view.Source?.AbsoluteUri;
                if (view == ActiveView)
                {
                    if (!address.Focused && !addressEditing) UpdateAddressFromActiveView();
                    else UpdateBookmarkButton();
                }
            };
            core.DocumentTitleChanged += delegate
            {
                string title = core.DocumentTitle;
                string tabTitle = String.IsNullOrWhiteSpace(title) ? "New tab" : Truncate(title, 28);
                page.ToolTipText = String.IsNullOrWhiteSpace(title) ? tabTitle : Truncate(title, 180);
                if (!String.Equals(page.Text, tabTitle, StringComparison.Ordinal)) page.Text = tabTitle;
                if (view == ActiveView) UpdateWindowTitle(tabTitle);
                if (!privateMode && String.Equals(title, "ZSEC DNR PASS", StringComparison.Ordinal))
                {
                    dnrRuntimeVerified = true;
                    WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                }
            };
            core.NavigationCompleted += delegate(
                object sender,
                CoreWebView2NavigationCompletedEventArgs args
            )
            {
                bool latest = args.NavigationId == latestNavigation;
                bool isActiveView = latest && view == ActiveView;
                if (isActiveView)
                {
                    navigationProgress.Visible = false;
                    protectionPulse.Active = false;
                }
                string typedUrl = null;
                AddressVisit pending;
                if (typedNavigationPending.TryGetValue(view, out pending) &&
                    pending.NavigationId == args.NavigationId)
                {
                    typedUrl = pending.Url;
                    typedNavigationPending.Remove(view);
                }
                if (!latest) return;
                pendingNavigations.Remove(view);
                if (!BrowserRequestPolicy.IsGmailInbox(view.Source)) gmailRetryAttempted.Remove(view);
                // WebView2 reports ConnectionAborted even when a document with a successful HTTP
                // response deliberately stops the load. A superseded navigation also ends early.
                bool receivedPage = args.WebErrorStatus == CoreWebView2WebErrorStatus.ConnectionAborted &&
                    args.HttpStatusCode >= 200 && args.HttpStatusCode < 300;
                if (!args.IsSuccess && !receivedPage)
                {
                    if (isActiveView)
                        runtimeStatus.Text = args.WebErrorStatus == CoreWebView2WebErrorStatus.OperationCanceled
                            ? "Navigation cancelled"
                            : "Page could not finish loading · " + args.WebErrorStatus;
                    lastNavigationHttps = false;
                    lastTabAction = "navigation_failed_" + args.WebErrorStatus.ToString().ToLowerInvariant();
                    WriteRuntimeEvidence(
                        CoreWebView2Environment.GetAvailableBrowserVersionString()
                    );
                    return;
                }
                if (isActiveView)
                {
                    string protection = privateMode ? "Private tab · Brave Search · Native protection active" :
                        dnrRuntimeVerified ? "Local DNR probe passed" :
                        shieldsExtensionEnabled ? "Shields extension installed" : "Native protection active";
                    runtimeStatus.Text = protection + " · Microsoft Chromium " +
                        CoreWebView2Environment.GetAvailableBrowserVersionString();
                }
                lastNavigationHttps = view.Source != null &&
                    String.Equals(view.Source.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase);
                TryRecordHistory(view, core.DocumentTitle, typedUrl);
                if (view == ActiveView)
                {
                    UpdateBookmarkButton();
                    QueueGmailConnectionCheck(view);
                }
                if (view.Source != null && String.Equals(
                    view.Source.Host,
                    "newtab.zsec.local",
                    StringComparison.OrdinalIgnoreCase
                ))
                {
                    BeginInvoke(new Action(async delegate
                    {
                        await ApplyNewTabThemeAsync(view);
                    }));
                }
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                if (loginAssistant.Enabled && !privateMode && view == ActiveView)
                {
                    BeginInvoke(new Action(async delegate
                    {
                        await ConfigureLoginPageAsync(view);
                    }));
                }
                if (view.Source != null && BrowserRequestPolicy.IsYoutubeSite(view.Source.Host))
                {
                    BeginInvoke(new Action(async delegate
                    {
                        await RefreshYoutubeProtectionStatusAsync(view);
                    }));
                }
            };
            core.NewWindowRequested += delegate(object sender, CoreWebView2NewWindowRequestedEventArgs args)
            {
                // Block first; only reviewed login pairs or exact user permissions
                // may create a window. User gesture alone is never sufficient.
                args.Handled = true;
                if (view.Parent == downloadHost) return;
                string requestedUri = args.Uri;
                popupRequestCount++;
                BrowserPopupDecision popupDecision = BrowserPopupPolicy.Evaluate(
                    requestedUri,
                    view.Source == null ? null : view.Source.AbsoluteUri,
                    args.IsUserInitiated,
                    productData.Settings.PopupAllowedOrigins,
                    tabs.TabPages.Count < MaximumTabs,
                    DateTime.UtcNow - lastAllowedPopupUtc >= TimeSpan.FromSeconds(2),
                    highRiskMode
                );
                if (!popupDecision.Allowed)
                {
                    popupBlockedCount++;
                    lastTabAction = "popup_blocked_" + popupDecision.Reason;
                    if (view == ActiveView)
                    {
                        string site = String.IsNullOrWhiteSpace(popupDecision.OpenerOrigin)
                            ? "this page"
                            : popupDecision.OpenerOrigin;
                        switch (popupDecision.Reason)
                        {
                            case "tab_limit":
                                runtimeStatus.Text = "Popup blocked because the tab limit is reached.";
                                break;
                            case "unsafe_target":
                                runtimeStatus.Text = "Unsafe or non-HTTPS popup blocked from " + site + ".";
                                break;
                            case "background_request":
                                runtimeStatus.Text = "Background popup blocked from " + site + ".";
                                break;
                            case "rate_limited":
                                runtimeStatus.Text = "Popup burst blocked from " + site + ".";
                                break;
                            default:
                                runtimeStatus.Text = "Popup blocked from " + site +
                                    ". Use the main menu to allow user-requested popups for this exact HTTPS site.";
                                break;
                        }
                    }
                    WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                    return;
                }
                lastAllowedPopupUtc = DateTime.UtcNow;
                CoreWebView2Deferral popupDeferral = args.GetDeferral();
                try
                {
                    BeginInvoke(new Action(async delegate
                    {
                        try
                        {
                            // Let WebView2 navigate its requested window, retaining
                            // window.opener/postMessage required by OAuth flows.
                            WebView2 popupView = await CreateTab(requestedUri, true, navigate: false, privateMode: privateMode);
                            args.NewWindow = popupView.CoreWebView2;
                            popupView.CoreWebView2.WindowCloseRequested += delegate
                            {
                                if (isClosing || IsDisposed) return;
                                BeginInvoke(new Action(delegate
                                {
                                    if (popupView.IsDisposed) return;
                                    TabPage popupPage = popupView.Parent as TabPage;
                                    if (popupPage != null) CloseTabAt(tabs.TabPages.IndexOf(popupPage), false);
                                }));
                            };
                            popupAllowedCount++;
                            lastTabAction = "popup_opened_" + popupDecision.Reason;
                        }
                        catch (Exception exception)
                        {
                            popupBlockedCount++;
                            lastTabAction = "popup_failed";
                            navigationProgress.Visible = false;
                            runtimeStatus.Text = "Popup tab failed safely: " + Truncate(exception.Message, 90);
                        }
                        finally
                        {
                            popupDeferral.Complete();
                            WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                        }
                    }));
                }
                catch (Exception exception)
                {
                    popupDeferral.Complete();
                    popupBlockedCount++;
                    lastTabAction = "popup_schedule_failed";
                    runtimeStatus.Text = "Popup remained blocked: " + Truncate(exception.Message, 90);
                    WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                }
            };
            core.PermissionRequested += delegate(object sender, CoreWebView2PermissionRequestedEventArgs args)
            {
                HandlePermissionRequested(view, args);
            };
            core.ServerCertificateErrorDetected += delegate(object sender, CoreWebView2ServerCertificateErrorDetectedEventArgs args)
            {
                args.Action = CoreWebView2ServerCertificateErrorAction.Cancel;
            };
            core.DefaultDownloadDialogCornerAlignment = CoreWebView2DefaultDownloadDialogCornerAlignment.TopRight;
            core.DefaultDownloadDialogMargin = new Point(12, 8);
            core.DownloadStarting += delegate(object sender, CoreWebView2DownloadStartingEventArgs args)
            {
                HandleDownloadStarting(view, args);
            };
            core.ContainsFullScreenElementChanged += delegate
            {
                BeginInvoke(new Action(delegate
                {
                    if (view == ActiveView)
                    {
                        SetFullScreen(core.ContainsFullScreenElement);
                    }
                }));
            };
            core.ProcessFailed += delegate(object sender, CoreWebView2ProcessFailedEventArgs args)
            {
                if (view != ActiveView) return;
                switch (args.ProcessFailedKind)
                {
                    case CoreWebView2ProcessFailedKind.BrowserProcessExited:
                        runtimeStatus.Text = "Browser engine closed. Exit ZSEC Browser and reopen it to restore the session.";
                        break;
                    case CoreWebView2ProcessFailedKind.RenderProcessExited:
                        protectionPulse.Active = false;
                        runtimeStatus.Text = "This tab stopped. Press Ctrl+R to reload it.";
                        break;
                    case CoreWebView2ProcessFailedKind.RenderProcessUnresponsive:
                        runtimeStatus.Text = "This tab is not responding. You can switch tabs or retry.";
                        break;
                }
            };
        }

        private async Task ApplyNewTabThemeAsync(WebView2 view)
        {
            if (view == null || view.CoreWebView2 == null || view.Source == null) return;
            if (!String.Equals(view.Source.Host, "newtab.zsec.local", StringComparison.OrdinalIgnoreCase)) return;
            string script = "(()=>{const s=document.documentElement.style;" +
                "s.setProperty('--z-bg','" + ColorTranslator.ToHtml(Background) + "');" +
                "s.setProperty('--z-panel','" + ColorTranslator.ToHtml(PanelBackground) + "');" +
                "s.setProperty('--z-surface','" + ColorTranslator.ToHtml(ElevatedSurface) + "');" +
                "s.setProperty('--z-text','" + ColorTranslator.ToHtml(Foreground) + "');" +
                "s.setProperty('--z-muted','" + ColorTranslator.ToHtml(Muted) + "');" +
                "s.setProperty('--z-accent','" + ColorTranslator.ToHtml(Accent) + "');" +
                "s.setProperty('--z-border','" + ColorTranslator.ToHtml(theme.Border) + "');})();";
            if (IsPrivateView(view)) script += "document.documentElement.dataset.mode='private';";
            await view.ExecuteScriptAsync(script);
        }

        private async Task ConfigureLoginPageAsync(WebView2 view)
        {
            if (view == null || view.CoreWebView2 == null || view.Source == null ||
                view != ActiveView || IsPrivateView(view) || !loginAssistant.Enabled) return;
            string origin;
            try
            {
                origin = BrowserCredentialWorkflowPolicy.NormalizeSecureOrigin(view.Source);
            }
            catch (ArgumentException) { return; }
            if (String.Equals(view.Source.Host, "newtab.zsec.local", StringComparison.OrdinalIgnoreCase))
                return;

            if (productData.Settings.PasswordSaveEnabled &&
                !BrowserCredentialWorkflowPolicy.IsNeverSaveOrigin(productData.Settings, origin))
            {
                string previous;
                if (loginRequestIds.TryGetValue(view, out previous))
                    loginRequestTracker.Consume(previous);
                string requestId = loginRequestTracker.Issue();
                loginRequestIds[view] = requestId;
                await view.CoreWebView2.ExecuteScriptAsync(
                    loginAssistant.BuildCaptureScript(requestId, origin)
                );
            }

            if (!productData.Settings.PasswordAutofillEnabled) return;
            IList<BrowserVaultEntry> candidates;
            try { candidates = loginAssistant.CredentialsForOrigin(view.Source); }
            catch (Exception exception)
            {
                runtimeStatus.Text = "Saved logins are unavailable: " + Truncate(exception.Message, 80);
                return;
            }
            if (candidates.Count == 0) return;
            BrowserVaultEntry selected = candidates[0];
            if (candidates.Count > 1)
            {
                using (BrowserCredentialPickerDialog picker =
                    new BrowserCredentialPickerDialog(origin, candidates))
                {
                    if (picker.ShowDialog(this) != DialogResult.OK) return;
                    selected = picker.SelectedEntry;
                }
            }
            if (selected == null || view.Source == null || view != ActiveView) return;
            string currentOrigin;
            try { currentOrigin = BrowserCredentialWorkflowPolicy.NormalizeSecureOrigin(view.Source); }
            catch (ArgumentException) { return; }
            if (!String.Equals(currentOrigin, origin, StringComparison.Ordinal)) return;
            await view.CoreWebView2.ExecuteScriptAsync(
                loginAssistant.BuildFillScript(selected, currentOrigin)
            );
            runtimeStatus.Text = "Saved login filled for this exact HTTPS site.";
        }

        private void HandleLoginMessage(
            WebView2 view,
            CoreWebView2WebMessageReceivedEventArgs args
        )
        {
            if (view == null || view != ActiveView || view.Source == null ||
                IsPrivateView(view) || !productData.Settings.PasswordSaveEnabled) return;
            string expected;
            if (!loginRequestIds.TryGetValue(view, out expected)) return;
            BrowserCredentialMessage message = loginAssistant.ParseCapture(
                args.WebMessageAsJson,
                args.Source,
                view.Source.AbsoluteUri
            );
            if (message == null ||
                !String.Equals(message.RequestId, expected, StringComparison.Ordinal) ||
                !loginRequestTracker.Consume(message.RequestId)) return;
            loginRequestIds.Remove(view);

            BrowserCredentialPromptPlan plan;
            try { plan = loginAssistant.EvaluateSave(message); }
            catch (Exception exception)
            {
                runtimeStatus.Text = "Password prompt unavailable: " + Truncate(exception.Message, 80);
                return;
            }
            if (plan.Kind == BrowserCredentialPromptKind.None) return;
            bool update = plan.Kind == BrowserCredentialPromptKind.Update;
            using (BrowserLoginSavePrompt prompt = new BrowserLoginSavePrompt(
                plan.Origin,
                message.Username,
                update
            ))
            {
                prompt.ShowDialog(this);
                if (prompt.Decision == BrowserLoginSaveDecision.NeverForSite)
                {
                    try
                    {
                        loginAssistant.NeverForOrigin(plan.Origin);
                        runtimeStatus.Text = "Password prompts disabled for this exact HTTPS site.";
                    }
                    catch (Exception exception)
                    {
                        runtimeStatus.Text = "Never-save preference failed: " +
                            Truncate(exception.Message, 80);
                    }
                    return;
                }
                if (prompt.Decision != BrowserLoginSaveDecision.Save) return;
            }
            try
            {
                loginAssistant.Save(
                    message,
                    plan,
                    update
                        ? BrowserCredentialPromptDecision.Update
                        : BrowserCredentialPromptDecision.Save
                );
                runtimeStatus.Text = update
                    ? "Saved password updated after confirmation."
                    : "Password saved after confirmation.";
            }
            catch (Exception exception)
            {
                runtimeStatus.Text = "Password was not saved: " + Truncate(exception.Message, 80);
            }
        }

        private void ApplyLoginAssistantSettings()
        {
            foreach (WebView2 view in browserViews.ToArray())
            {
                if (view.CoreWebView2 == null) continue;
                view.CoreWebView2.Settings.IsWebMessageEnabled = loginAssistant.Enabled && !IsPrivateView(view);
                if (!loginAssistant.Enabled)
                {
                    string requestId;
                    if (loginRequestIds.TryGetValue(view, out requestId))
                        loginRequestTracker.Consume(requestId);
                    loginRequestIds.Remove(view);
                }
            }
            if (loginAssistant.Enabled && ActiveView != null)
            {
                BeginInvoke(new Action(async delegate
                {
                    await ConfigureLoginPageAsync(ActiveView);
                }));
            }
        }

        private void ReleaseLoginRequest(WebView2 view)
        {
            string requestId;
            if (view != null && loginRequestIds.TryGetValue(view, out requestId))
                loginRequestTracker.Consume(requestId);
            if (view != null) loginRequestIds.Remove(view);
        }

        private void AttachRequestPolicy(WebView2 view)
        {
            CoreWebView2 core = view.CoreWebView2;
            ChangeNativeRequestFilters(core, highRiskMode, true);
            core.WebResourceRequested += delegate(object sender, CoreWebView2WebResourceRequestedEventArgs args)
            {
                HandleWebResourceRequested(view, args);
            };
            requestPolicyViews.Add(view);
            view.Disposed += delegate { requestPolicyViews.Remove(view); };
        }

        private void ApplyNativeRequestMode(bool strict)
        {
            if (strict == highRiskMode) return;
            foreach (WebView2 view in requestPolicyViews)
            {
                var core = view.CoreWebView2;
                ChangeNativeRequestFilters(core, strict, true);
                ChangeNativeRequestFilters(core, highRiskMode, false);
            }
            highRiskMode = strict;
        }

        private void ChangeNativeRequestFilters(CoreWebView2 core, bool strict, bool add)
        {
            IEnumerable<string> filters = strict ? new[] { "*" } : standardRequestFilters;
            foreach (string filter in filters)
            {
                if (add)
                    core.AddWebResourceRequestedFilter(filter, CoreWebView2WebResourceContext.All,
                        CoreWebView2WebResourceRequestSourceKinds.All);
                else
                    core.RemoveWebResourceRequestedFilter(filter, CoreWebView2WebResourceContext.All,
                        CoreWebView2WebResourceRequestSourceKinds.All);
            }
        }

        private async Task EnsureShieldsExtensionAsync(CoreWebView2Profile profile)
        {
            if (extensionInstallTask == null)
            {
                extensionInstallTask = InstallShieldsExtensionAsync(profile);
            }
            await extensionInstallTask;
        }

        private async Task InstallShieldsExtensionAsync(CoreWebView2Profile profile)
        {
            try
            {
                CoreWebView2BrowserExtension shields =
                    await profile.AddBrowserExtensionAsync(installedExtensionRoot);
                if (!String.Equals(shields.Id, ExpectedShieldsExtensionId, StringComparison.Ordinal) ||
                    !String.Equals(shields.Name, "ZSEC Browser Shields", StringComparison.Ordinal))
                {
                    throw new InvalidShieldsExtensionIdentityException();
                }
                if (!shields.IsEnabled)
                {
                    await shields.EnableAsync(true);
                }
                shieldsExtensionEnabled = true;
                installedShieldsExtensionId = shields.Id;
                shieldsExtensionStatus = "enabled";
            }
            catch (InvalidShieldsExtensionIdentityException)
            {
                throw new InvalidOperationException(
                    "The Browser Shields extension identity is invalid."
                );
            }
            catch (Exception exception)
            {
                // WebView2 extension support can vary across serviced Windows/runtime
                // builds. Native request filtering remains active, so an unavailable
                // optional extension layer must not make the whole browser unusable.
                shieldsExtensionEnabled = false;
                installedShieldsExtensionId = "unavailable";
                shieldsExtensionStatus = FormatShieldsExtensionFailure(exception);
            }
        }

        private void StageBundledExtensionForInstall()
        {
            const int MaximumExtensionFiles = 256;
            const long MaximumExtensionBytes = 32L * 1024L * 1024L;
            string staging = installedExtensionRoot + ".staging-" + Guid.NewGuid().ToString("N");
            string previous = installedExtensionRoot + ".previous-" + Guid.NewGuid().ToString("N");
            int fileCount = 0;
            long totalBytes = 0;
            Directory.CreateDirectory(staging);
            try
            {
                foreach (string source in Directory.EnumerateFiles(extensionRoot, "*", SearchOption.AllDirectories))
                {
                    AssertRequiredRegularFile(source);
                    string relative = source.Substring(extensionRoot.Length).TrimStart(Path.DirectorySeparatorChar);
                    string destination = Path.GetFullPath(Path.Combine(staging, relative));
                    string stagingBoundary = Path.GetFullPath(staging) + Path.DirectorySeparatorChar;
                    if (!destination.StartsWith(stagingBoundary, StringComparison.OrdinalIgnoreCase))
                    {
                        throw new InvalidOperationException("Browser Shields contains an unsafe path.");
                    }
                    FileInfo input = new FileInfo(source);
                    fileCount++;
                    totalBytes += input.Length;
                    if (fileCount > MaximumExtensionFiles || totalBytes > MaximumExtensionBytes)
                    {
                        throw new InvalidDataException("Browser Shields exceeds its install bounds.");
                    }
                    Directory.CreateDirectory(Path.GetDirectoryName(destination));
                    File.Copy(source, destination, false);
                }
                string stagedManifest = Path.Combine(staging, "manifest.json");
                if (!String.Equals(
                    ComputeSha256RegularFile(stagedManifest),
                    extensionManifestSha256,
                    StringComparison.Ordinal
                ))
                {
                    throw new InvalidDataException("Browser Shields manifest verification failed.");
                }
                if (Directory.Exists(installedExtensionRoot))
                {
                    RejectReparseDirectory(installedExtensionRoot);
                    Directory.Move(installedExtensionRoot, previous);
                }
                try
                {
                    Directory.Move(staging, installedExtensionRoot);
                }
                catch
                {
                    if (Directory.Exists(previous) && !Directory.Exists(installedExtensionRoot))
                    {
                        Directory.Move(previous, installedExtensionRoot);
                    }
                    throw;
                }
                if (Directory.Exists(previous)) Directory.Delete(previous, true);
            }
            finally
            {
                if (Directory.Exists(staging)) Directory.Delete(staging, true);
            }
        }

        private static string FormatShieldsExtensionFailure(Exception exception)
        {
            string message = (exception.Message ?? String.Empty)
                .Replace('\r', ' ')
                .Replace('\n', ' ')
                .Replace('=', '-');
            return "unavailable:" + exception.GetType().Name +
                ":hresult=0x" + exception.HResult.ToString("X8") +
                ":message=" + Truncate(message, 160);
        }

        private sealed class InvalidShieldsExtensionIdentityException : Exception
        {
        }

        private void PositionMediaBadge()
        {
            if (mediaBadge == null || !mediaBadge.Visible) return;
            int right = isFullScreen ? ClientSize.Width - 12 : shieldStatus.Left - 12;
            mediaBadge.Location = new Point(Math.Max(0, right - mediaBadge.Width), isFullScreen ? 10 : shieldStatus.Top);
        }

        private void RefreshMediaBadge()
        {
            MediaAccess devices = MediaAccess.None;
            foreach (var grant in mediaAccess.Values) devices |= grant;
            if (devices == MediaAccess.None)
            {
                mediaBadge.Visible = false;
                return;
            }
            string label = devices == MediaAccess.Camera ? "CAMERA ACCESS" :
                devices == MediaAccess.Microphone ? "MIC ACCESS" : "CAMERA + MIC ACCESS";
            mediaBadge.Text = "\u25CF  " + label;
            mediaBadge.AccessibleName = label;
            mediaBadge.Visible = true;
            PositionMediaBadge();
            mediaBadge.BringToFront();
        }

        private void ClearMediaAccess(WebView2 view)
        {
            if (mediaAccess.Remove(view)) RefreshMediaBadge();
        }

        private void HandlePermissionRequested(WebView2 view, CoreWebView2PermissionRequestedEventArgs args)
        {
            args.SavesInProfile = false;
            args.State = CoreWebView2PermissionState.Deny;
            var kind = args.PermissionKind;
            bool camera = kind == CoreWebView2PermissionKind.Camera;
            if (!camera && kind != CoreWebView2PermissionKind.Microphone) return;
            if (!IsActiveMediaView(view) || (ActiveForm != this && pendingDevices.Count == 0)) return;
            Uri requestingPage = view.Source;
            string origin;
            DateTime available;
            if (!BrowserMediaPolicy.TryGetPromptOrigin(args.Uri, requestingPage.AbsoluteUri, out origin) ||
                (nextDevicePrompt.TryGetValue(kind, out available) && DateTime.UtcNow < available) ||
                !pendingDevices.Add(kind)) return;

            var core = view.CoreWebView2;
            var deferral = args.GetDeferral();
            bool navigated = false;
            EventHandler<CoreWebView2NavigationStartingEventArgs> cancelOnNavigation =
                delegate { navigated = true; };
            core.NavigationStarting += cancelOnNavigation;
            string device = camera ? "camera" : "microphone";
            // Chromium can request both devices together. Finish each prompt independently.
            Action prompt = async delegate
            {
                await mediaPromptGate.WaitAsync();
                try
                {
                    if (navigated || !IsActiveMediaView(view) || ActiveForm != this ||
                        !Equals(view.Source, requestingPage)) return;
                    if (MessageBox.Show(this, origin + " wants to use your " + device + ". Allow this request?",
                        "ZSEC Browser " + device + " access", MessageBoxButtons.YesNo,
                        MessageBoxIcon.Question, MessageBoxDefaultButton.Button2) == DialogResult.Yes &&
                        !navigated && IsActiveMediaView(view) && ActiveForm == this && Equals(view.Source, requestingPage))
                    {
                        args.State = CoreWebView2PermissionState.Allow;
                        MediaAccess existing;
                        mediaAccess.TryGetValue(view, out existing);
                        mediaAccess[view] = existing | (camera ? MediaAccess.Camera : MediaAccess.Microphone);
                        RefreshMediaBadge();
                    }
                }
                finally
                {
                    try
                    {
                        if (!view.IsDisposed) core.NavigationStarting -= cancelOnNavigation;
                        deferral.Complete();
                    }
                    finally
                    {
                        pendingDevices.Remove(kind);
                        nextDevicePrompt[kind] = DateTime.UtcNow.AddSeconds(3);
                        mediaPromptGate.Release();
                    }
                }
            };
            try { BeginInvoke(prompt); }
            catch (InvalidOperationException)
            {
                pendingDevices.Remove(kind);
                if (!view.IsDisposed) core.NavigationStarting -= cancelOnNavigation;
                deferral.Complete();
            }
        }

        private bool IsActiveMediaView(WebView2 view)
        {
            return !isClosing && !highRiskMode && Visible && WindowState != FormWindowState.Minimized &&
                !view.IsDisposed && view == ActiveView && view.Source != null;
        }

        private void HandleNavigationStarting(
            WebView2 view,
            CoreWebView2NavigationStartingEventArgs args,
            bool allowShieldsSettings
        )
        {
            Uri uri;
            if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out uri))
            {
                args.Cancel = true;
                navigationProgress.Visible = false;
                return;
            }

            if (IsAboutBlank(args.Uri))
            {
                return;
            }

            if (allowShieldsSettings)
            {
                if (IsExpectedShieldsSettingsUri(args.Uri)) return;
                args.Cancel = true;
                navigationProgress.Visible = false;
                ShowBlockedNotice("The verified Shields controls tab is locked to its extension origin.");
                return;
            }

            if (uri.Scheme == Uri.UriSchemeHttp)
            {
                args.Cancel = true;
                if (highRiskMode)
                {
                    navigationProgress.Visible = false;
                    ShowBlockedNotice("High-Risk Browsing blocked plaintext HTTP navigation.");
                }
                else
                {
                    BeginInvoke(new Action(delegate { NavigateView(view, UpgradeToHttps(uri).AbsoluteUri); }));
                }
                return;
            }

            if (!IsAllowedWebUri(args.Uri, true))
            {
                args.Cancel = true;
                navigationProgress.Visible = false;
                ShowBlockedNotice("ZSEC blocked a non-web or unsafe navigation scheme.");
                return;
            }

            string cleaned = RemoveTrackingParameters(uri);
            if (!String.Equals(cleaned, uri.AbsoluteUri, StringComparison.Ordinal))
            {
                args.Cancel = true;
                trackingCleanupCount++;
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
                BeginInvoke(new Action(delegate { NavigateView(view, cleaned); }));
            }
        }

        private void HandleWebResourceRequested(WebView2 view, CoreWebView2WebResourceRequestedEventArgs args)
        {
            Uri requestUri;
            if (!Uri.TryCreate(args.Request.Uri, UriKind.Absolute, out requestUri))
            {
                BlockRequest(args);
                return;
            }

            if (requestUri.Scheme != Uri.UriSchemeHttps && requestUri.Scheme != Uri.UriSchemeHttp)
            {
                return;
            }

            string topLevelUrl = view.Source == null ? String.Empty : view.Source.AbsoluteUri;
            Uri probeTopLevel;
            if (args.ResourceContext == CoreWebView2WebResourceContext.Script &&
                Uri.TryCreate(topLevelUrl, UriKind.Absolute, out probeTopLevel) &&
                String.Equals(probeTopLevel.Host, "newtab.zsec.local", StringComparison.OrdinalIgnoreCase) &&
                String.Equals(requestUri.Host, "native-policy-probe.invalid", StringComparison.OrdinalIgnoreCase) &&
                String.Equals(requestUri.AbsolutePath, "/zsec-native-probe.js", StringComparison.Ordinal))
            {
                nativeSubresourceRuntimeProbePassed = true;
                BlockRequest(args);
                return;
            }
            if (productData.Settings.BlockYoutubeAds &&
                BrowserRequestPolicy.IsYoutubeAdRequest(topLevelUrl, requestUri.AbsoluteUri))
            {
                youtubeRequestBlockCount++;
                BlockRequest(args);
                return;
            }

            if (args.ResourceContext != CoreWebView2WebResourceContext.Document &&
                BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                    topLevelUrl,
                    requestUri.AbsoluteUri,
                    trackerDomains,
                    !highRiskMode
                ))
            {
                nativeTrackerBlockCount++;
                BlockRequest(args);
                return;
            }

            if (highRiskMode && ActiveHighRiskContexts.Contains(args.ResourceContext.ToString()))
            {
                Uri topLevel;
                if (Uri.TryCreate(topLevelUrl, UriKind.Absolute, out topLevel) &&
                    !IsSameSite(topLevel.Host, requestUri.Host))
                {
                    BlockRequest(args);
                }
            }
        }

        private void BlockRequest(CoreWebView2WebResourceRequestedEventArgs args)
        {
            byte[] body = Encoding.UTF8.GetBytes("Blocked by ZSEC Browser Shields");
            args.Response = environment.CreateWebResourceResponse(
                new MemoryStream(body, false),
                403,
                "Blocked by ZSEC",
                "Content-Type: text/plain; charset=utf-8\r\nCache-Control: no-store"
            );
            blockedRequestCount++;
            blockedLabel.Text = "Native policy blocks: " + blockedRequestCount.ToString();
            if (!blockEvidenceTimer.Enabled) blockEvidenceTimer.Start();
        }

        private bool RunNativePolicySelfTest()
        {
            const string YoutubePage = "https://www.youtube.com/watch?v=zsec-policy-probe";
            return BrowserRequestPolicy.IsYoutubeAdRequest(
                    YoutubePage,
                    "https://www.youtube.com/pagead/zsec-policy-probe"
                ) &&
                BrowserRequestPolicy.IsYoutubeAdRequest(
                    YoutubePage,
                    "https://static.doubleclick.net/instream/ad_status.js"
                ) &&
                !BrowserRequestPolicy.IsYoutubeAdRequest(
                    YoutubePage,
                    "https://www.youtube.com/youtubei/v1/player"
                ) &&
                BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                    "https://newtab.zsec.local/native-request-probe.html",
                    "https://doubleclick.net/zsec-native-probe.js",
                    trackerDomains,
                    !highRiskMode
                ) &&
                !BrowserRequestPolicy.IsReviewedThirdPartyTracker(
                    "https://www.youtube.com/watch?v=zsec-policy-probe",
                    "https://i.ytimg.com/vi/zsec-policy-probe/default.jpg",
                    trackerDomains,
                    !highRiskMode
                );
        }

        private async Task RefreshYoutubeProtectionStatusAsync(WebView2 view)
        {
            if (youtubeStatusRefreshActive || view == null || view.CoreWebView2 == null ||
                view.Source == null || !BrowserRequestPolicy.IsYoutubeSite(view.Source.Host))
            {
                return;
            }
            youtubeStatusRefreshActive = true;
            try
            {
                string result = await view.CoreWebView2.ExecuteScriptAsync(
                    "globalThis.__zsecYoutubeProtection ? ({" +
                    "loaded:globalThis.__zsecYoutubeProtection.loaded," +
                    "removedFields:globalThis.__zsecYoutubeProtection.removedFields," +
                    "hiddenContainers:globalThis.__zsecYoutubeProtection.hiddenContainers," +
                    "skipControlsUsed:globalThis.__zsecYoutubeProtection.skipControlsUsed}) : null"
                );
                object parsed = new System.Web.Script.Serialization.JavaScriptSerializer()
                    .DeserializeObject(result);
                Dictionary<string, object> status = parsed as Dictionary<string, object>;
                if (status == null || !status.ContainsKey("loaded") ||
                    !Convert.ToBoolean(status["loaded"]))
                {
                    return;
                }
                youtubeScriptLoaded = true;
                int interventions = SafeStatusCount(status, "removedFields") +
                    SafeStatusCount(status, "hiddenContainers") +
                    SafeStatusCount(status, "skipControlsUsed");
                youtubeScriptInterventionCount = Math.Max(
                    youtubeScriptInterventionCount,
                    interventions
                );
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            }
            catch
            {
                // A page transition can invalidate script execution. The next bounded timer tick retries.
            }
            finally
            {
                youtubeStatusRefreshActive = false;
            }
        }

        private static int SafeStatusCount(Dictionary<string, object> status, string key)
        {
            object value;
            if (!status.TryGetValue(key, out value) || value == null) return 0;
            try
            {
                return Math.Max(0, Convert.ToInt32(value));
            }
            catch
            {
                return 0;
            }
        }

        private void TryRecordHistory(WebView2 view, string title, string typedUrl)
        {
            if (!CanPersistProductData(false)) return;
            if (view == null || view.Source == null || IsPrivateView(view)) return;
            string url = view.Source.AbsoluteUri;
            if (!IsAllowedWebUri(url, true) ||
                String.Equals(
                    view.Source.Host,
                    "newtab.zsec.local",
                    StringComparison.OrdinalIgnoreCase
                ) ||
                IsExpectedShieldsSettingsUri(url))
            {
                return;
            }
            try
            {
                productStore.AddHistory(productData, title, url, typedUrl);
                RefreshAddressSuggestions();
            }
            catch (Exception exception)
            {
                runtimeStatus.Text = "History was not saved: " + Truncate(exception.Message, 90);
            }
        }

        private void UpdateDownloadButton()
        {
            if (isClosing) return;
            int count = downloads.CountFor(IsPrivateView(ActiveView));
            downloadButton.Text = count == 0 ? "↓" : "↓ " + count;
            string tooltip = count == 0 ? "Downloads (Ctrl+J)" :
                "Downloads (Ctrl+J) · " + count + " unfinished";
            downloadButton.ToolTipText = tooltip;
            downloadButton.AccessibleName = tooltip;
        }

        private void AddPageContextCommands(WebView2 view, CoreWebView2ContextMenuRequestedEventArgs args)
        {
            var target = args.ContextMenuTarget;
            if (target.IsEditable) return;
            string selection = target.HasSelection ? target.SelectionText?.Trim() : null;
            if (!String.IsNullOrEmpty(selection))
            {
                var search = view.CoreWebView2.Environment.CreateContextMenuItem(
                    "Search Google for selected text", null, CoreWebView2ContextMenuItemKind.Command
                );
                search.CustomItemSelected += delegate
                {
                    BeginInvoke(new Action(async delegate { await SearchSelectedTextAsync(view, selection); }));
                };
                args.MenuItems.Add(search);
            }
            if (CanViewPageSource(view))
            {
                var source = view.CoreWebView2.Environment.CreateContextMenuItem(
                    "View page source", null, CoreWebView2ContextMenuItemKind.Command
                );
                source.CustomItemSelected += delegate
                {
                    BeginInvoke(new Action(async delegate { await ViewPageSourceAsync(view); }));
                };
                args.MenuItems.Add(source);
            }
        }

        private async Task SearchSelectedTextAsync(WebView2 view, string selection)
        {
            if (isClosing || view.IsDisposed) return;
            DismissAddressEdit();
            const int maximumQuery = 2048;
            if (selection.Length > maximumQuery)
                selection = selection.Substring(0, Char.IsHighSurrogate(selection[maximumQuery - 1])
                    ? maximumQuery - 1 : maximumQuery);
            string destination = BrowserSearchProviders.BuildSearchUrl("google", selection);
            try { await CreateTab(destination, true, privateMode: IsPrivateView(view)); }
            catch (Exception) { runtimeStatus.Text = "Could not open a search tab."; }
        }

        private void OpenFindBar(WebView2 view)
        {
            DismissAddressEdit();
            var core = view?.CoreWebView2;
            if (core == null) return;
            if (findView != view)
            {
                CloseFindBar(false);
                findView = view;
                try
                {
                    core.Find.MatchCountChanged += UpdateFindResult;
                    core.Find.ActiveMatchIndexChanged += UpdateFindResult;
                }
                catch (COMException)
                {
                    findResult.Text = "Find unavailable";
                }
            }
            findBar.Show();
            findBox.Focus();
            findBox.SelectAll();
        }

        private void CloseFindBar(bool refocus)
        {
            WebView2 view = findView;
            if (view == null) return;
            findView = null;
            findDelay.Stop();
            var core = view.IsDisposed ? null : view.CoreWebView2;
            if (core != null)
            {
                try
                {
                    core.Find.MatchCountChanged -= UpdateFindResult;
                    core.Find.ActiveMatchIndexChanged -= UpdateFindResult;
                    core.Find.Stop();
                }
                catch (COMException) { }
                catch (InvalidOperationException) { }
            }
            findBar.Hide();
            findBox.Clear();
            findResult.Text = String.Empty;
            if (refocus && !view.IsDisposed) view.Focus();
        }

        private async Task StartFindAsync()
        {
            findDelay.Stop();
            WebView2 view = findView;
            var core = view?.CoreWebView2;
            if (core == null) return;
            string term = findBox.Text;
            try
            {
                if (term.Length == 0)
                {
                    core.Find.Stop();
                    findResult.Text = String.Empty;
                    return;
                }
                var options = core.Environment.CreateFindOptions();
                options.FindTerm = term;
                options.ShouldHighlightAllMatches = true;
                options.SuppressDefaultFindDialog = true;
                await core.Find.StartAsync(options);
                if (findView == view && term == findBox.Text) UpdateFindResult(core.Find, null);
            }
            catch (COMException) { if (findView == view) findResult.Text = "Find unavailable"; }
            catch (InvalidOperationException) { if (findView == view) findResult.Text = "Find unavailable"; }
        }

        private void MoveFind(bool previous)
        {
            if (findView == null || findBox.TextLength == 0) return;
            try
            {
                var find = findView.CoreWebView2.Find;
                if (previous) find.FindPrevious();
                else find.FindNext();
            }
            catch (COMException) { findResult.Text = "Find unavailable"; }
            catch (InvalidOperationException) { findResult.Text = "Find unavailable"; }
        }

        private void UpdateFindResult(object sender, object args)
        {
            if (findView == null || findBox.TextLength == 0) return;
            var find = findView.CoreWebView2.Find;
            int count = find.MatchCount;
            int active = find.ActiveMatchIndex;
            findResult.Text = count == 0 ? "No matches" : active < 1
                ? count.ToString() + " matches" : active.ToString() + " of " + count.ToString();
        }

        private static bool CanViewPageSource(WebView2 view)
        {
            Uri url = view == null || view.IsDisposed ? null : view.Source;
            return url != null && url.Scheme == Uri.UriSchemeHttps && url.Host != "newtab.zsec.local";
        }

        private async Task ViewPageSourceAsync(WebView2 view)
        {
            DismissAddressEdit();
            if (!CanViewPageSource(view)) return;
            Uri page = view.Source;
            var core = view.CoreWebView2;
            if (core == null) return;
            var json = new JavaScriptSerializer { MaxJsonLength = MaximumSourceCharacters * 8 };
            try
            {
                string content = await ReadOriginalPageSourceAsync(view, json);
                bool original = content != null;
                if (!original)
                {
                    string readMarkup = "document.documentElement?.outerHTML.slice(0, " +
                        (MaximumSourceCharacters + 1).ToString(System.Globalization.CultureInfo.InvariantCulture) +
                        ") ?? null";
                    content = json.Deserialize<string>(await core.ExecuteScriptAsync(readMarkup));
                }
                if (view.IsDisposed || !Equals(view.Source, page)) return;
                if (String.IsNullOrEmpty(content))
                {
                    runtimeStatus.Text = "Source is unavailable for this page.";
                    return;
                }
                bool truncated = content.Length > MaximumSourceCharacters;
                if (truncated) content = content.Substring(0, MaximumSourceCharacters);
                using (var dialog = new BrowserPageSourceDialog(page.IdnHost, content, original, truncated))
                    dialog.ShowDialog(this);
            }
            catch (COMException) { runtimeStatus.Text = "Source is unavailable for this page."; }
            catch (InvalidOperationException) { runtimeStatus.Text = "Source is unavailable for this page."; }
            catch (ArgumentException) { runtimeStatus.Text = "Source is unavailable for this page."; }
        }

        private static async Task<byte[]> CapturePageSourceAsync(CoreWebView2WebResourceResponseView response)
        {
            try
            {
                using (Stream content = await response.GetContentAsync())
                {
                    if (content == null) return null;
                    return await Task.Run(delegate
                    {
                        using (var buffer = new MemoryStream())
                        {
                            var chunk = new byte[32 * 1024];
                            int remaining = MaximumSourceBytes;
                            while (remaining > 0)
                            {
                                int count = content.Read(chunk, 0, Math.Min(chunk.Length, remaining));
                                if (count == 0) break;
                                buffer.Write(chunk, 0, count);
                                remaining -= count;
                            }
                            return buffer.ToArray();
                        }
                    });
                }
            }
            catch (COMException) { return null; }
            catch (InvalidOperationException) { return null; }
            catch (IOException) { return null; }
        }

        private async Task<string> ReadOriginalPageSourceAsync(WebView2 view, JavaScriptSerializer json)
        {
            PageSourceResponse response;
            if (!pageResponses.TryGetValue(view, out response)) return null;
            byte[] content = await response.Body;
            if (content == null || content.Length == 0 || view.IsDisposed) return null;
            try
            {
                string charset = response.Charset;
                if (String.IsNullOrEmpty(charset))
                    charset = json.Deserialize<string>(await view.CoreWebView2.ExecuteScriptAsync("document.characterSet"));
                Encoding encoding = String.IsNullOrEmpty(charset) ? Encoding.UTF8 : Encoding.GetEncoding(charset);
                using (var reader = new StreamReader(new MemoryStream(content, false), encoding, true))
                {
                    var chars = new char[MaximumSourceCharacters + 1];
                    int length = reader.ReadBlock(chars, 0, chars.Length);
                    return new string(chars, 0, length);
                }
            }
            catch (COMException) { return null; }
            catch (InvalidOperationException) { return null; }
            catch (ArgumentException) { return null; }
        }

        private void PrintActivePage()
        {
            DismissAddressEdit();
            try { ActiveView?.CoreWebView2?.ShowPrintUI(CoreWebView2PrintDialogKind.Browser); }
            catch (COMException) { runtimeStatus.Text = "Print is unavailable for this page."; }
            catch (InvalidOperationException) { runtimeStatus.Text = "Print is unavailable for this page."; }
        }

        private void OnDownloadsChanged()
        {
            UpdateDownloadButton();
            if (isClosing || downloadHost.Controls.Count == 0) return;
            BeginInvoke(new Action(delegate
            {
                foreach (WebView2 view in downloadHost.Controls.OfType<WebView2>().ToArray())
                {
                    if (!downloads.HasTransfersIn(view)) view.Dispose();
                }
            }));
        }

        private void ShowDownloads()
        {
            DismissAddressEdit();
            WebView2 view = ActiveView;
            if (view?.CoreWebView2 == null) return;
            try { view.CoreWebView2.OpenDefaultDownloadDialog(); }
            catch (COMException) { runtimeStatus.Text = "The download panel could not be opened."; }
            catch (InvalidOperationException) { runtimeStatus.Text = "The download panel is unavailable. Try another tab."; }
        }

        private void OpenDownloadFolder()
        {
            string folder = productData.Settings.DownloadDirectory;
            try
            {
                Directory.CreateDirectory(folder);
                Process.Start(new ProcessStartInfo { FileName = folder, UseShellExecute = true });
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException ||
                exception is System.ComponentModel.Win32Exception)
            {
                runtimeStatus.Text = "The configured download folder could not be opened.";
            }
        }

        private void HandleDownloadStarting(WebView2 view, CoreWebView2DownloadStartingEventArgs args)
        {
            args.Handled = true;
            args.Cancel = true;
            if (view.Parent == downloadHost) return;
            var deferral = args.GetDeferral();
            try
            {
                // Let the WebView2 callback return before a native modal dialog opens.
                BeginInvoke(new Action(async delegate
                {
                    await downloadPromptGate.WaitAsync();
                    try
                    {
                        if (isClosing || view.IsDisposed || view.Parent == downloadHost) return;
                        RestoreFromTray();
                        string path = ApproveDownload(args);
                        if (path == null || isClosing || view.IsDisposed) return;
                        args.ResultFilePath = path;
                        downloads.Track(args.DownloadOperation, view, path, IsPrivateView(view));
                        args.Cancel = false;
                        args.Handled = false;
                    }
                    catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException ||
                        exception is ArgumentException || exception is COMException || exception is InvalidOperationException)
                    {
                        runtimeStatus.Text = "The download could not be started. Check its destination folder.";
                    }
                    finally
                    {
                        downloadPromptGate.Release();
                        FinishDownloadPrompt(deferral);
                    }
                }));
            }
            catch (InvalidOperationException) { FinishDownloadPrompt(deferral); }
        }

        private static void FinishDownloadPrompt(CoreWebView2Deferral deferral)
        {
            try { deferral.Complete(); }
            catch (COMException) { }
            catch (InvalidOperationException) { }
        }

        private string ApproveDownload(CoreWebView2DownloadStartingEventArgs args)
        {
            string name = SanitizeFileName(Path.GetFileName(args.ResultFilePath));
            string host = Uri.TryCreate(args.DownloadOperation.Uri, UriKind.Absolute, out Uri source) &&
                !String.IsNullOrEmpty(source.IdnHost) ? source.IdnHost : "this page";
            if (MessageBox.Show(this, name + " from " + host + "\r\n\r\nAllow this download?",
                "ZSEC download confirmation", MessageBoxButtons.YesNo, MessageBoxIcon.Question,
                MessageBoxDefaultButton.Button2) != DialogResult.Yes) return null;

            string folder = productData.Settings.DownloadDirectory;
            if (!productData.Settings.AskDownloadLocation)
                return GetAvailableDownloadPath(folder, name);
            using (var picker = new SaveFileDialog
            {
                Title = "Save downloaded file",
                FileName = name,
                InitialDirectory = Directory.Exists(folder) ? folder :
                    Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), "Downloads"),
                OverwritePrompt = true
            })
            {
                while (picker.ShowDialog(this) == DialogResult.OK)
                {
                    if (!downloads.IsReserved(picker.FileName) && !File.Exists(picker.FileName + ".crdownload"))
                        return picker.FileName;
                    MessageBox.Show(this, "A transfer already uses that filename. Choose a different name.",
                        "Downloads", MessageBoxButtons.OK, MessageBoxIcon.Information);
                }
                return null;
            }
        }

        private string GetAvailableDownloadPath(string directory, string fileName)
        {
            string root = Path.GetFullPath(directory);
            Directory.CreateDirectory(root);
            RejectReparseDirectory(root);
            string stem = Path.GetFileNameWithoutExtension(fileName);
            string extension = Path.GetExtension(fileName);
            for (int index = 0; index <= 9999; index++)
            {
                string name = index == 0 ? fileName : stem + " (" + index + ")" + extension;
                string candidate = Path.Combine(root, name);
                if (!downloads.IsReserved(candidate) && !File.Exists(candidate) &&
                    !Directory.Exists(candidate) && !File.Exists(candidate + ".crdownload")) return candidate;
            }
            throw new IOException("No available download file name could be allocated.");
        }

        private void AddressKeyDown(object sender, KeyEventArgs args)
        {
            if (args.KeyCode == Keys.Down || args.KeyCode == Keys.Up)
            {
                if (!addressSuggestionPopup.Visible) RefreshAddressSuggestions(true);
                int count = addressSuggestions.Items.Count;
                if (count == 0) return;
                int index = addressSuggestions.SelectedIndex;
                int next = args.KeyCode == Keys.Down ? index + 1 : Math.Max(0, index) - 1;
                addressSuggestions.SelectedIndex = (next + count) % count;
                args.SuppressKeyPress = true;
            }
            else if (args.KeyCode == Keys.Escape)
            {
                address.Focus();
                UpdateAddressFromActiveView();
                address.SelectAll();
                args.SuppressKeyPress = true;
            }
            else if (args.KeyCode == Keys.Enter)
            {
                args.SuppressKeyPress = true;
                BrowserAddressSuggestion selected = !args.Control && addressSuggestionPopup.Visible
                    ? addressSuggestions.SelectedItem as BrowserAddressSuggestion
                    : null;
                NavigateFromAddress(selected);
            }
        }

        private void NavigateFromAddress(BrowserAddressSuggestion selected)
        {
            WebView2 view = ActiveView;
            if (view == null || view.CoreWebView2 == null) return;
            string entered = address.Text.Trim();
            if (selected == null && entered.Length == 0) return;
            string destination = selected == null
                ? Program.ResolveDestination(new[] { entered }, AddressSearchEngine(view))
                : selected.Url;
            Uri uri;
            if (Uri.TryCreate(destination, UriKind.Absolute, out uri))
            {
                if (uri.Scheme == Uri.UriSchemeHttp && !highRiskMode) uri = UpgradeToHttps(uri);
                if (uri.Scheme == Uri.UriSchemeHttps) destination = RemoveTrackingParameters(uri);
            }
            addressSuggestionPopup.Hide();
            addressEditing = false;
            view.Focus();
            typedNavigationPending.Remove(view);
            if (!IsPrivateView(view) && IsAllowedWebUri(destination, true))
                typedNavigationPending[view] = new AddressVisit { Url = destination };
            NavigateView(view, destination);
        }

        private static Uri UpgradeToHttps(Uri uri)
        {
            UriBuilder upgraded = new UriBuilder(uri) { Scheme = Uri.UriSchemeHttps };
            if (uri.IsDefaultPort) upgraded.Port = -1;
            return upgraded.Uri;
        }

        private void SearchOpenTabs()
        {
            if (tabs.TabPages.Count == 0) return;
            TabSearchDialog.Entry[] entries = tabs.TabPages.Cast<TabPage>().Select(page =>
            {
                WebView2 view = page.Controls.Count == 0 ? null : page.Controls[0] as WebView2;
                Uri source = view == null ? null : view.Source;
                string title = view == null || view.CoreWebView2 == null ? null : view.CoreWebView2.DocumentTitle;
                string host = source != null && IsAllowedWebUri(source.AbsoluteUri, true) &&
                    !BrowserRequestPolicy.HostMatchesDomain(source.Host, "zsec.local") ? source.IdnHost : String.Empty;
                return new TabSearchDialog.Entry(page, String.IsNullOrWhiteSpace(title) ? page.Text : title, host);
            }).ToArray();

            using (TabSearchDialog dialog = new TabSearchDialog(entries, tabs.SelectedTab))
            {
                if (dialog.ShowDialog(this) != DialogResult.OK) return;
                TabPage selected = dialog.SelectedPage;
                if (selected != null && tabs.TabPages.Contains(selected)) tabs.SelectedTab = selected;
            }
            if (ActiveView != null) ActiveView.Focus();
        }

        private async Task DuplicateActiveTabAsync()
        {
            WebView2 view = ActiveView;
            Uri source = view == null ? null : view.Source;
            if (source == null || !IsAllowedWebUri(source.AbsoluteUri, true))
            {
                ShowBlockedNotice("Only web pages can be duplicated.");
                return;
            }

            await tabMutationGate.WaitAsync();
            try
            {
                if (!isClosing) await CreateTab(source.AbsoluteUri, true, privateMode: IsPrivateView(view));
            }
            catch (Exception exception)
            {
                if (!isClosing) ShowBlockedNotice("Couldn't duplicate this tab. " + Truncate(exception.Message, 85));
            }
            finally { tabMutationGate.Release(); }
        }

        private void QueueGmailConnectionCheck(WebView2 view)
        {
            if (!CanCheckGmail(view) || gmailRetryAttempted.Contains(view) || !checkingGmail.Add(view)) return;
            BeginInvoke(new Action(async delegate
            {
                try
                {
                    // Give Gmail time to start up and require two consistent observations.
                    bool previous = false;
                    for (int attempt = 0; attempt < 7; attempt++)
                    {
                        await Task.Delay(1700);
                        if (!CanCheckGmail(view)) return;
                        bool disconnected = await GmailNeedsRetryAsync(view);
                        if (previous && disconnected && gmailRetryAttempted.Add(view))
                        {
                            await ReconnectGmailAsync(view, false);
                            return;
                        }
                        previous = disconnected;
                    }
                }
                finally { checkingGmail.Remove(view); }
            }));
        }

        private bool CanCheckGmail(WebView2 view)
        {
            return !isClosing && !highRiskMode && !repairingGmail && Visible && !hiddenInTray &&
                WindowState != FormWindowState.Minimized && !address.Focused &&
                view != null && view == ActiveView && !view.IsDisposed && view.CoreWebView2 != null &&
                !tabsReloadingWithoutCache.Contains(view) && BrowserRequestPolicy.IsGmailInbox(view.Source);
        }

        private async Task<bool> GmailNeedsRetryAsync(WebView2 view)
        {
            if (!CanCheckGmail(view)) return false;
            try
            {
                string safe = await view.ExecuteScriptAsync(BrowserGmailRecovery.Check);
                return CanCheckGmail(view) && safe == "true";
            }
            catch (COMException) { return false; }
            catch (InvalidOperationException) { return false; }
        }

        private Task RepairGmailAsync()
        {
            return ReconnectGmailAsync(ActiveView, true);
        }

        private async Task ReconnectGmailAsync(WebView2 view, bool showReport)
        {
            if (repairingGmail || !BrowserRequestPolicy.IsGmailInbox(view?.Source) ||
                view.CoreWebView2 == null || !tabsReloadingWithoutCache.Add(view)) return;

            repairingGmail = true;
            var core = view.CoreWebView2;
            var failures = new SortedDictionary<string, int>(StringComparer.Ordinal);
            var json = new System.Web.Script.Serialization.JavaScriptSerializer
            {
                MaxJsonLength = 4096,
                RecursionLimit = 8
            };
            int documentStatus = 0;
            bool workerBypassed = false;
            bool reporting = false;
            bool reloadSent = false;
            CoreWebView2DevToolsProtocolEventReceiver receiver = null;
            using (var stop = new CancellationTokenSource())
            {
                EventHandler<CoreWebView2DevToolsProtocolEventReceivedEventArgs> failed = delegate(object sender,
                    CoreWebView2DevToolsProtocolEventReceivedEventArgs args)
                {
                    try
                    {
                        var details = json.Deserialize<Dictionary<string, object>>(args.ParameterObjectAsJson);
                        object value;
                        if (details == null || !details.TryGetValue("errorText", out value)) return;
                        string code = value as string;
                        if (code == null || code.Length > 64 || code == "net::ERR_ABORTED" ||
                            !code.StartsWith("net::ERR_", StringComparison.Ordinal) ||
                            code.Substring(9).Any(ch => !(ch >= 'A' && ch <= 'Z') && !(ch >= '0' && ch <= '9') && ch != '_'))
                            return;
                        int count;
                        if (failures.TryGetValue(code, out count) || failures.Count < 12)
                            failures[code] = count + 1;
                    }
                    catch (ArgumentException) { }
                    catch (InvalidOperationException) { }
                };
                EventHandler<CoreWebView2NavigationStartingEventArgs> leaving = delegate(object sender,
                    CoreWebView2NavigationStartingEventArgs args)
                {
                    Uri destination;
                    if (!Uri.TryCreate(args.Uri, UriKind.Absolute, out destination) ||
                        !BrowserRequestPolicy.IsGmailInbox(destination)) stop.Cancel();
                };
                EventHandler<CoreWebView2NavigationCompletedEventArgs> completed =
                    delegate(object sender, CoreWebView2NavigationCompletedEventArgs args)
                    {
                        if (reloadSent) documentStatus = args.HttpStatusCode;
                    };

                core.NavigationStarting += leaving;
                core.NavigationCompleted += completed;
                EventHandler closed = delegate { stop.Cancel(); };
                view.Disposed += closed;
                runtimeStatus.Text = "Reconnecting Gmail with a fresh reload…";
                try
                {
                    if (showReport)
                    {
                        receiver = core.GetDevToolsProtocolEventReceiver("Network.loadingFailed");
                        receiver.DevToolsProtocolEventReceived += failed;
                        await core.CallDevToolsProtocolMethodAsync("Network.enable", "{}");
                        reporting = true;
                    }
                    if (stop.IsCancellationRequested) return;
                    await core.CallDevToolsProtocolMethodAsync("Network.setBypassServiceWorker", "{\"bypass\":true}");
                    workerBypassed = true;
                    if (stop.IsCancellationRequested) return;
                    if (!showReport && (!Visible || hiddenInTray || view != ActiveView || address.Focused ||
                        await view.ExecuteScriptAsync(BrowserGmailRecovery.Check) != "true" ||
                        stop.IsCancellationRequested || view != ActiveView || !Visible || address.Focused)) return;
                    reloadSent = true;
                    await core.CallDevToolsProtocolMethodAsync("Page.reload", "{\"ignoreCache\":true}");
                    await Task.Delay(TimeSpan.FromSeconds(7), stop.Token);
                }
                catch (OperationCanceledException) { }
                catch (Exception error) when (error is COMException || error is InvalidOperationException ||
                    error is NotImplementedException)
                {
                    if (showReport && !stop.IsCancellationRequested && !isClosing && view == ActiveView) view.Reload();
                }
                finally
                {
                    if (!view.IsDisposed)
                    {
                        core.NavigationStarting -= leaving;
                        core.NavigationCompleted -= completed;
                        view.Disposed -= closed;
                        if (receiver != null) receiver.DevToolsProtocolEventReceived -= failed;
                        try
                        {
                            if (workerBypassed)
                                await core.CallDevToolsProtocolMethodAsync("Network.setBypassServiceWorker", "{\"bypass\":false}");
                            if (reporting) await core.CallDevToolsProtocolMethodAsync("Network.disable", "{}");
                        }
                        catch (Exception error) when (error is COMException || error is InvalidOperationException ||
                            error is NotImplementedException) { }
                    }
                    repairingGmail = false;
                    tabsReloadingWithoutCache.Remove(view);
                }
                if (showReport && !isClosing && !stop.IsCancellationRequested && view == ActiveView &&
                    BrowserRequestPolicy.IsGmailInbox(view.Source))
                {
                    string summary = documentStatus > 0 ? "Gmail document HTTP status " + documentStatus :
                        "Gmail document status was unavailable during the check.";
                    runtimeStatus.Text = summary;
                    string errors = failures.Count == 0 ? "No browser network errors captured." :
                        String.Join(Environment.NewLine, failures.Select(item => item.Key + "  ×" + item.Value));
                    using (var dialog = new BrowserConnectionReport(summary, errors, reporting, workerBypassed))
                    {
                        dialog.ShowDialog(this);
                    }
                }
            }
        }

        private Task HardReloadAsync()
        {
            return ReloadWithoutCacheAsync(ActiveView);
        }

        private async Task ReloadWithoutCacheAsync(WebView2 view)
        {
            if (view == null || view.IsDisposed || view.CoreWebView2 == null ||
                !tabsReloadingWithoutCache.Add(view)) return;

            var core = view.CoreWebView2;
            Uri page = view.Source;
            var complete = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            ulong? reloadId = null;
            bool reloadIssued = false;
            EventHandler<CoreWebView2NavigationStartingEventArgs> started = delegate(object sender,
                CoreWebView2NavigationStartingEventArgs args)
            {
                if (reloadIssued && args.NavigationKind == CoreWebView2NavigationKind.Reload)
                    reloadId = args.NavigationId;
                else if (!reloadId.HasValue || reloadId.Value != args.NavigationId)
                    complete.TrySetResult(false);
            };
            EventHandler<CoreWebView2NavigationCompletedEventArgs> finished = delegate(object sender,
                CoreWebView2NavigationCompletedEventArgs args)
            {
                if (reloadId == args.NavigationId) complete.TrySetResult(args.IsSuccess);
            };
            EventHandler closed = delegate { complete.TrySetResult(false); };
            core.NavigationStarting += started;
            core.NavigationCompleted += finished;
            view.Disposed += closed;

            bool bypassed = false;
            try
            {
                // WebView2 shares the HTTP cache across the profile. Bypass cache and the
                // service worker in this WebView only during the user-requested reload.
                await core.CallDevToolsProtocolMethodAsync("Network.setBypassServiceWorker", "{\"bypass\":true}");
                bypassed = true;
                if (complete.Task.IsCompleted || isClosing || view.IsDisposed || !Equals(page, view.Source)) return;
                reloadIssued = true;
                await core.CallDevToolsProtocolMethodAsync("Page.reload", "{\"ignoreCache\":true}");
                await Task.WhenAny(complete.Task, Task.Delay(10000));
            }
            catch (Exception exception) when (exception is COMException ||
                exception is InvalidOperationException || exception is NotImplementedException)
            {
                if (!complete.Task.IsCompleted && !isClosing && !view.IsDisposed && Equals(page, view.Source))
                {
                    if (view == ActiveView) runtimeStatus.Text = "Fresh reload unavailable. Reloading normally.";
                    view.Reload();
                }
            }
            finally
            {
                if (!view.IsDisposed)
                {
                    core.NavigationStarting -= started;
                    core.NavigationCompleted -= finished;
                    view.Disposed -= closed;
                    if (bypassed)
                    {
                        try { await core.CallDevToolsProtocolMethodAsync("Network.setBypassServiceWorker", "{\"bypass\":false}"); }
                        catch (Exception exception) when (exception is COMException ||
                            exception is InvalidOperationException || exception is NotImplementedException) { }
                    }
                }
                tabsReloadingWithoutCache.Remove(view);
            }
        }

        private void BrowserKeyDown(object sender, KeyEventArgs args)
        {
            if (args.Modifiers == Keys.Control && QueuePageCommand(args.KeyCode))
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                return;
            }
            if (args.Control && args.KeyCode == Keys.L)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(FocusAddressBar));
            }
            else if (args.Control && args.KeyCode == Keys.J)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(ShowDownloads));
            }
            else if (args.Control && args.Shift && args.KeyCode == Keys.A)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(SearchOpenTabs));
            }
            else if (args.Control && args.Shift && args.KeyCode == Keys.N)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(async delegate { await CreateNewTabCommandAsync("keyboard_private", privateMode: true); }));
            }
            else if (args.Control && args.Shift && args.KeyCode == Keys.T)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(async delegate { await ReopenClosedTabAsync(); }));
            }
            else if (args.Control && args.KeyCode == Keys.T)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(delegate { CreateTabFromKeyboardAsync(); }));
            }
            else if (args.Control && args.Shift && args.KeyCode == Keys.R)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(async delegate { await HardReloadAsync(); }));
            }
            else if (args.Control && args.KeyCode == Keys.R)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(delegate { if (ActiveView != null) ActiveView.Reload(); }));
            }
            else if (args.Control && args.KeyCode == Keys.W && tabs.TabPages.Count > 1)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(CloseActiveTab));
            }
            else if (args.Alt && args.KeyCode == Keys.Left)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(delegate { if (ActiveView != null && ActiveView.CanGoBack) ActiveView.GoBack(); }));
            }
            else if (args.Alt && args.KeyCode == Keys.Right)
            {
                args.SuppressKeyPress = true;
                args.Handled = true;
                BeginInvoke(new Action(delegate { if (ActiveView != null && ActiveView.CanGoForward) ActiveView.GoForward(); }));
            }
        }

        private bool QueuePageCommand(Keys key)
        {
            WebView2 view = ActiveView;
            if (key == Keys.F)
                BeginInvoke(new Action(delegate { OpenFindBar(view); }));
            else if (key == Keys.U)
                BeginInvoke(new Action(async delegate { await ViewPageSourceAsync(view); }));
            else
                return false;
            return true;
        }

        protected override bool ProcessCmdKey(ref Message message, Keys keyData)
        {
            if ((keyData & Keys.Modifiers) == Keys.Control && QueuePageCommand(keyData & Keys.KeyCode)) return true;
            if (keyData == (Keys.Control | Keys.Shift | Keys.A))
            {
                BeginInvoke(new Action(SearchOpenTabs));
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.R))
            {
                BeginInvoke(new Action(async delegate { await HardReloadAsync(); }));
                return true;
            }
            if (keyData == Keys.F11)
            {
                SetFullScreen(!isFullScreen);
                return true;
            }
            if (keyData == Keys.Escape && isFullScreen)
            {
                SetFullScreen(false);
                return true;
            }
            if (keyData == (Keys.Control | Keys.L))
            {
                FocusAddressBar();
                return true;
            }
            if (keyData == (Keys.Control | Keys.T))
            {
                CreateTabFromKeyboardAsync();
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.N))
            {
                BeginInvoke(new Action(async delegate { await CreateNewTabCommandAsync("keyboard_private", privateMode: true); }));
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.T))
            {
                BeginInvoke(new Action(async delegate { await ReopenClosedTabAsync(); }));
                return true;
            }
            if (keyData == (Keys.Control | Keys.W))
            {
                if (tabs.TabPages.Count > 1) CloseActiveTab();
                return true;
            }
            if (keyData == (Keys.Control | Keys.R))
            {
                if (ActiveView != null) ActiveView.Reload();
                return true;
            }
            if (keyData == (Keys.Control | Keys.P))
            {
                PrintActivePage();
                return true;
            }
            if (keyData == (Keys.Control | Keys.D))
            {
                AddActiveBookmark(this, EventArgs.Empty);
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.B))
            {
                ToggleBookmarksBar(this, EventArgs.Empty);
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.O))
            {
                ShowBookmarksManager();
                return true;
            }
            if (keyData == (Keys.Control | Keys.J))
            {
                ShowDownloads();
                return true;
            }
            if (keyData == (Keys.Control | Keys.H))
            {
                ShowHistory();
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.Delete))
            {
                ClearBrowsingHistory();
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.P))
            {
                ShowPasswords();
                return true;
            }
            if (keyData == (Keys.Control | Keys.Oemcomma))
            {
                BeginInvoke(new Action(async delegate { await ShowSettingsAsync(); }));
                return true;
            }
            if (keyData == (Keys.Alt | Keys.F))
            {
                ShowMainMenu();
                return true;
            }
            if (keyData == Keys.F6)
            {
                address.Focus();
                address.SelectAll();
                return true;
            }
            if (keyData == Keys.Tab && address.Focused && ActiveView != null)
            {
                DismissAddressEdit();
                ActiveView.Focus();
                return true;
            }
            if (keyData == (Keys.Control | Keys.Tab))
            {
                SelectRelativeTab(1);
                return true;
            }
            if (keyData == (Keys.Control | Keys.Shift | Keys.Tab))
            {
                SelectRelativeTab(-1);
                return true;
            }
            if (keyData == (Keys.Alt | Keys.Left))
            {
                if (ActiveView != null && ActiveView.CanGoBack) ActiveView.GoBack();
                return true;
            }
            if (keyData == (Keys.Alt | Keys.Right))
            {
                if (ActiveView != null && ActiveView.CanGoForward) ActiveView.GoForward();
                return true;
            }
            return base.ProcessCmdKey(ref message, keyData);
        }

        private void SetFullScreen(bool enabled)
        {
            if (enabled == isFullScreen) return;
            isFullScreen = enabled;
            if (enabled)
            {
                fullScreenControlVisibility.Clear();
                foreach (Control control in Controls)
                {
                    if (control == tabHost || control == mediaBadge) continue;
                    fullScreenControlVisibility[control] = control.Visible;
                    control.Visible = false;
                }
                windowedBorderStyle = FormBorderStyle;
                windowedState = WindowState;
                windowedTabItemSize = tabs.ItemSize;
                FormBorderStyle = FormBorderStyle.None;
                WindowState = FormWindowState.Maximized;
                tabs.ItemSize = new Size(tabs.ItemSize.Width, 1);
                newTabButton.Visible = false;
                PositionMediaBadge();
                runtimeStatus.Text = "Fullscreen media · F11 or Esc to exit";
                return;
            }

            FormBorderStyle = windowedBorderStyle;
            WindowState = windowedState;
            tabs.ItemSize = windowedTabItemSize;
            newTabButton.Visible = true;
            foreach (KeyValuePair<Control, bool> entry in fullScreenControlVisibility)
            {
                entry.Key.Visible = entry.Value;
            }
            fullScreenControlVisibility.Clear();
            PositionMediaBadge();
            PositionNewTabButton();
            runtimeStatus.Text = "Runtime ready · Microsoft Chromium " +
                CoreWebView2Environment.GetAvailableBrowserVersionString();
        }

        private void SelectRelativeTab(int delta)
        {
            if (tabs.TabPages.Count <= 1) return;
            int current = Math.Max(0, tabs.SelectedIndex);
            int next = (current + delta + tabs.TabPages.Count) % tabs.TabPages.Count;
            tabs.SelectedIndex = next;
            ActiveView?.Focus();
        }

        private void Navigate(string destination)
        {
            if (ActiveView != null) NavigateView(ActiveView, destination);
        }

        private async void CreateTabFromKeyboardAsync()
        {
            await CreateNewTabCommandAsync("keyboard");
        }

        private void NavigateView(WebView2 view, string destination)
        {
            if (!IsAllowedWebUri(destination, true))
            {
                ShowBlockedNotice("ZSEC blocked the requested address.");
                return;
            }
            pendingNavigations[view] = destination;
            view.CoreWebView2.Navigate(destination);
        }

        private void ToggleHighRiskMode(object sender, EventArgs args)
        {
            if (!CanPersistProductData(true)) return;
            bool requested = !highRiskMode;
            productData.Settings.NativeStrictMode = requested;
            try
            {
                productStore.Save(productData);
                ApplyNativeRequestMode(requested);
                if (highRiskMode) closedTabs.Clear();
            }
            catch (Exception exception)
            {
                productData.Settings.NativeStrictMode = highRiskMode;
                MessageBox.Show(
                    "The native guard setting was not changed.\r\n\r\n" + exception.Message,
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning
                );
                return;
            }
            LayoutNavigationToolbar();
            highRiskButton.Checked = highRiskMode;
            highRiskButton.BackColor = highRiskMode ? Color.FromArgb(210, 74, 54) : PanelBackground;
            runtimeStatus.Text = highRiskMode
                ? "Strict native navigation policy enabled"
                : "Standard native navigation policy enabled";
            WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
        }

        private void ShowAbout(object sender, EventArgs args)
        {
            string runtime = environment == null ? "not initialized" : CoreWebView2Environment.GetAvailableBrowserVersionString();
            MessageBox.Show(
                "ZSEC Browser Community " + Program.ProductVersion + "\r\n\r\n" +
                "Engine: Microsoft Edge WebView2 (Chromium) " + runtime + "\r\n" +
                "Protection: Browser Shields MV3 + separate native strict policy\r\n" +
                "Policy provenance: " + trackerDomains.Count + " reviewed domains, " + trackingParameters.Count + " tracking parameters\r\n" +
                "Tracking prevention: Balanced\r\n" +
                "YouTube native protection: " +
                    (productData.Settings.BlockYoutubeAds ? "enabled" : "disabled") +
                    "; hook " + (youtubeScriptLoaded ? "observed" : "not yet observed") + "\r\n" +
                "Bookmarks/history: local per-user storage; no ZSEC cloud sync\r\n" +
                "Address search: " + BrowserSearchProviders.DisplayName(productData.Settings.SearchEngine) + "\r\n" +
                "Tray: native notification-area lifecycle with explicit exit\r\n" +
                "Profile: separate app data under LocalAppData\r\n" +
                "Permissions: camera and microphone prompts on the active HTTPS site in Standard mode\r\n" +
                "Host objects/web messaging: disabled\r\n\r\n" +
                "This is a hardened browser shell, not an independently maintained Chromium fork, " +
                "not antivirus, and not a guarantee against every exploit.",
                "About ZSEC Browser",
                MessageBoxButtons.OK,
                MessageBoxIcon.Information
            );
        }

        private bool CanRememberClosedTabs
        {
            get { return productData.Settings.RecordHistory && !highRiskMode && !isClosing; }
        }

        private async Task ReopenClosedTabAsync()
        {
            WebView2 createdView = null;
            TabPage previousTab = null;
            string destination = null;
            await tabMutationGate.WaitAsync();
            try
            {
                if (isClosing) return;
                if (!CanRememberClosedTabs)
                {
                    closedTabs.Clear();
                    runtimeStatus.Text = "Closed-tab recovery is off while history is disabled or High-Risk mode is on.";
                    return;
                }
                if (tabs.TabPages.Count >= MaximumTabs)
                {
                    runtimeStatus.Text = "Close a tab before reopening another one.";
                    return;
                }
                await environmentReady.Task;
                if (!closedTabs.TryTake(CanRememberClosedTabs, out destination))
                {
                    runtimeStatus.Text = "No closed web tab is available in this session.";
                    return;
                }
                previousTab = tabs.SelectedTab;
                createdView = await CreateTab(destination, true);
                lastTabAction = "closed_tab_reopened";
                runtimeStatus.Text = "Closed tab reopened with current protection settings.";
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            }
            catch
            {
                RollBackFailedTab(createdView, previousTab);
                if (destination != null) closedTabs.Remember(destination, CanRememberClosedTabs);
                runtimeStatus.Text = "The closed tab could not be reopened. Try again when the browser is ready.";
            }
            finally { tabMutationGate.Release(); }
        }

        private void CloseActiveTab()
        {
            if (tabs.SelectedIndex < 0) return;
            CloseTabAt(tabs.SelectedIndex);
        }

        private void CloseTabAt(int index, bool remember = true)
        {
            if (index < 0 || index >= tabs.TabPages.Count) return;
            TabPage page = tabs.TabPages[index];
            WebView2 view = page.Controls.Count > 0 ? page.Controls[0] as WebView2 : null;
            if (view != null)
            {
                bool privateMode = IsPrivateView(view);
                if (privateMode && downloads.CountFor(true) > 0 && browserViews.Count(IsPrivateView) == 1)
                {
                    if (MessageBox.Show(this, "Closing the last private tab stops its unfinished downloads. Close it?",
                        "Private downloads in progress", MessageBoxButtons.YesNo, MessageBoxIcon.Warning,
                        MessageBoxDefaultButton.Button2) != DialogResult.Yes) return;
                    downloads.CancelPrivateTransfers();
                }
                if (remember && !privateMode)
                    closedTabs.Remember(view.Source == null ? null : view.Source.AbsoluteUri, CanRememberClosedTabs);
                ReleaseLoginRequest(view);
                browserViews.Remove(view);
                youtubeScriptRegistrations.Remove(view);
                typedNavigationPending.Remove(view);
                lastPageAddresses.Remove(view);
                if (downloads.HasTransfersIn(view))
                {
                    // Keep download callbacks alive after the user closes the page.
                    downloadHost.Controls.Add(view);
                    view.CoreWebView2.IsMuted = true;
                    view.CoreWebView2.Navigate("about:blank");
                }
                else view.Dispose();
            }
            tabs.TabPages.RemoveAt(index);
            page.Dispose();
            PositionNewTabButton();
            if (environment != null)
            {
                lastTabAction = "closed";
                WriteRuntimeEvidence(CoreWebView2Environment.GetAvailableBrowserVersionString());
            }
            if (tabs.TabPages.Count == 0)
            {
                CreateTabFromKeyboardAsync();
            }
        }

        private void UpdateWindowTitle(string tabTitle)
        {
            string title = (IsPrivateView(ActiveView) ? "Private · " : "") + tabTitle + " - ZSEC Browser";
            if (!String.Equals(Text, title, StringComparison.Ordinal)) Text = title;
        }

        private void FocusAddressBar()
        {
            address.Focus();
            address.SelectAll();
            if (!addressEditing) RefreshAddressSuggestions(true);
        }

        private void UpdateAddressFromActiveView()
        {
            UpdateAddressSearchHint();
            addressSuggestionPopup.Hide();
            addressEditing = false;
            updatingAddress = true;
            try
            {
                WebView2 view = ActiveView;
                string source = view == null || view.Source == null ? String.Empty : view.Source.AbsoluteUri;
                address.Text = String.Equals(source, Program.NewTabUri, StringComparison.OrdinalIgnoreCase) ||
                    IsExpectedShieldsSettingsUri(source) ? String.Empty : source;
            }
            finally
            {
                updatingAddress = false;
            }
            UpdateBookmarkButton();
        }

        private void CheckAddressFocus()
        {
            if (!IsHandleCreated || IsDisposed) return;
            BeginInvoke(new Action(delegate
            {
                if (isClosing || IsDisposed || address.Focused) return;
                UpdateAddressFromActiveView();
            }));
        }

        private void DismissAddressEdit()
        {
            if (!addressEditing && !addressSuggestionPopup.Visible) return;
            UpdateAddressFromActiveView();
            addressSurface.ShowFocusCue = false;
            addressSurface.Invalidate();
        }

        private bool PlaceAddressSuggestions()
        {
            if (!Visible || WindowState == FormWindowState.Minimized || isFullScreen) return false;
            int contentTop = tabs.PointToScreen(tabs.DisplayRectangle.Location).Y;
            return addressSuggestionPopup.PlaceAt(addressSurface, contentTop, addressSuggestionHeight);
        }

        private void PositionAddressSuggestions()
        {
            if (addressSuggestionPopup.Visible && !PlaceAddressSuggestions())
                addressSuggestionPopup.Hide();
        }

        private void RefreshAddressSuggestions(bool fromInput = false)
        {
            if (!fromInput && !addressSuggestionPopup.Visible) return;
            if (!address.Focused) return;
            if (IsPrivateView(ActiveView) || (addressEditing && address.Text.StartsWith("@", StringComparison.Ordinal)))
            {
                addressSuggestionPopup.Hide();
                return;
            }

            string input = addressEditing ? address.Text : String.Empty;
            BrowserAddressSuggestion[] results = productStore.GetAddressSuggestions(productData, input, 7).ToArray();
            if (results.Length == 0)
            {
                addressSuggestionPopup.Hide();
                return;
            }

            BrowserAddressSuggestion previous = fromInput ? null : addressSuggestions.SelectedItem as BrowserAddressSuggestion;
            addressSuggestions.BeginUpdate();
            try
            {
                addressSuggestions.Items.Clear();
                addressSuggestions.Items.AddRange(results);
                if (previous != null)
                    addressSuggestions.SelectedIndex = Array.FindIndex(results, item =>
                        String.Equals(item.Url, previous.Url, StringComparison.Ordinal));
            }
            finally { addressSuggestions.EndUpdate(); }

            addressSuggestionHeight = 4 + results.Length * (addressSuggestions.ItemHeight + 2);
            if (!PlaceAddressSuggestions()) addressSuggestionPopup.Hide();
            else if (!addressSuggestionPopup.Visible) addressSuggestionPopup.Show(this);
        }

        private static bool IsSameSite(string first, string second)
        {
            string a = first.TrimEnd('.').ToLowerInvariant();
            string b = second.TrimEnd('.').ToLowerInvariant();
            return a == b || a.EndsWith("." + b, StringComparison.Ordinal) || b.EndsWith("." + a, StringComparison.Ordinal);
        }

        private static bool IsAllowedWebUri(string candidate, bool allowHttp)
        {
            Uri uri;
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out uri)) return false;
            if (uri.Scheme == Uri.UriSchemeHttps) return true;
            return allowHttp && uri.Scheme == Uri.UriSchemeHttp;
        }

        private static bool IsAboutBlank(string candidate)
        {
            return String.Equals(candidate, "about:blank", StringComparison.OrdinalIgnoreCase);
        }

        private static bool IsExpectedShieldsSettingsUri(string candidate)
        {
            Uri uri;
            if (!Uri.TryCreate(candidate, UriKind.Absolute, out uri)) return false;
            if (!String.Equals(uri.Scheme, "chrome-extension", StringComparison.OrdinalIgnoreCase) ||
                !String.Equals(uri.Host, ExpectedShieldsExtensionId, StringComparison.Ordinal) ||
                !String.Equals(uri.AbsolutePath, "/popup/index.html", StringComparison.Ordinal) ||
                !String.IsNullOrEmpty(uri.Fragment))
            {
                return false;
            }
            System.Collections.Specialized.NameValueCollection query = HttpUtility.ParseQueryString(uri.Query);
            if (!String.Equals(query["surface"], "tab", StringComparison.Ordinal)) return false;
            foreach (string key in query.AllKeys)
            {
                if (!String.Equals(key, "surface", StringComparison.Ordinal) &&
                    !String.Equals(key, "site", StringComparison.Ordinal))
                {
                    return false;
                }
            }
            string site = query["site"];
            return String.IsNullOrEmpty(site) ||
                (site.Length <= 253 &&
                 site.IndexOf("..", StringComparison.Ordinal) < 0 &&
                 site.All(character => Char.IsLetterOrDigit(character) || character == '.' || character == '-'));
        }

        private string RemoveTrackingParameters(Uri uri)
        {
            if (String.IsNullOrEmpty(uri.Query) ||
                BrowserLoginCompatibility.PreservesNavigationQuery(uri.AbsoluteUri))
                return uri.AbsoluteUri;
            System.Collections.Specialized.NameValueCollection query = HttpUtility.ParseQueryString(uri.Query);
            bool changed = false;
            foreach (string parameter in trackingParameters)
            {
                if (query[parameter] != null)
                {
                    query.Remove(parameter);
                    changed = true;
                }
            }
            if (!changed) return uri.AbsoluteUri;
            UriBuilder builder = new UriBuilder(uri);
            builder.Query = query.ToString();
            return builder.Uri.AbsoluteUri;
        }

        private static HashSet<string> LoadRequiredLines(string path)
        {
            FileInfo file = new FileInfo(path);
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("Required ZSEC policy is missing or unsafe: " + path);
            }
            return new HashSet<string>(
                File.ReadAllLines(path)
                    .Select(line => line.Trim().ToLowerInvariant())
                    .Where(line => line.Length > 0 && !line.StartsWith("#", StringComparison.Ordinal)),
                StringComparer.Ordinal
            );
        }

        private static void AssertRequiredRegularFile(string path)
        {
            FileInfo file = new FileInfo(path);
            if (!file.Exists || (file.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("Required ZSEC file is missing or unsafe: " + path);
            }
        }

        private static string ComputeSha256RegularFile(string path)
        {
            AssertRequiredRegularFile(path);
            using (FileStream stream = new FileStream(
                path,
                FileMode.Open,
                FileAccess.Read,
                FileShare.Read
            ))
            using (SHA256 digest = SHA256.Create())
            {
                return String.Concat(digest.ComputeHash(stream).Select(value => value.ToString("x2")));
            }
        }

        private static string ReadBoundedRegularText(string path, int maximumBytes)
        {
            AssertRequiredRegularFile(path);
            FileInfo file = new FileInfo(path);
            if (file.Length <= 0 || file.Length > maximumBytes)
            {
                throw new InvalidDataException("A required ZSEC script has an invalid size.");
            }
            return File.ReadAllText(path, new UTF8Encoding(false, true));
        }

        private static void RejectReparseDirectory(string path)
        {
            DirectoryInfo directory = new DirectoryInfo(path);
            if ((directory.Attributes & FileAttributes.ReparsePoint) != 0)
            {
                throw new InvalidOperationException("ZSEC refused a reparse-point profile boundary: " + path);
            }
        }

        private static string SanitizeFileName(string name)
        {
            if (String.IsNullOrWhiteSpace(name)) name = "download.bin";
            foreach (char invalid in Path.GetInvalidFileNameChars())
            {
                name = name.Replace(invalid, '_');
            }
            return Truncate(name, 180);
        }

        private static string Truncate(string value, int maximum)
        {
            if (String.IsNullOrEmpty(value) || value.Length <= maximum) return value;
            return value.Substring(0, maximum - 1) + "...";
        }

        private void ShowBlockedNotice(string message)
        {
            runtimeStatus.Text = message;
        }

        private void WriteRuntimeEvidence(string runtimeVersion)
        {
            string evidencePath = Path.Combine(productRoot, "runtime-state.txt");
            string temporary = evidencePath + ".tmp-" + Guid.NewGuid().ToString("N");
            WindowsIdentity identity = WindowsIdentity.GetCurrent();
            WindowsPrincipal principal = new WindowsPrincipal(identity);
            bool elevated = principal.IsInRole(WindowsBuiltInRole.Administrator);
            string[] lines =
            {
                "schema=zsec.browser.runtime.v1",
                "product=ZSEC Browser",
                "version=" + Program.ProductVersion,
                "engine=Microsoft Edge WebView2 Chromium",
                "engine_version=" + runtimeVersion,
                "profile_root=" + profileRoot,
                "tracker_domain_count=" + trackerDomains.Count.ToString(),
                "tracking_parameter_count=" + trackingParameters.Count.ToString(),
                "browser_shields_extension=" + (shieldsExtensionEnabled ? "enabled" : "unavailable"),
                "browser_shields_extension_status=" + shieldsExtensionStatus,
                "browser_shields_expected_id=" + ExpectedShieldsExtensionId,
                "browser_shields_installed_id=" + installedShieldsExtensionId,
                "browser_shields_manifest_sha256=" + extensionManifestSha256,
                "dnr_runtime_test_status=" + (dnrRuntimeVerified ? "passed" : "not_run"),
                "runtime_update_available=" + runtimeUpdateAvailable.ToString().ToLowerInvariant(),
                "tracking_prevention_requested=balanced",
                "tracking_prevention_effective=" + effectiveTrackingPrevention,
                "youtube_ui_assist=" + (shieldsExtensionEnabled ? "enabled_best_effort" : "unavailable"),
                "native_request_filter_source_kinds=all",
                "native_reviewed_tracker_blocking=enabled",
                "native_tracker_policy_self_test_status=" + (nativePolicySelfTestPassed ? "passed" : "failed"),
                "native_subresource_runtime_probe_status=" + (nativeSubresourceRuntimeProbePassed ? "passed" : "not_run"),
                "youtube_native_protection_enabled=" + productData.Settings.BlockYoutubeAds.ToString().ToLowerInvariant(),
                "youtube_protection_script_sha256=" + youtubeProtectionSha256,
                "youtube_protection_hook_status=" + (!productData.Settings.BlockYoutubeAds
                    ? "disabled_by_user"
                    : youtubeScriptLoaded ? "loaded" : "not_observed"),
                "youtube_request_block_count=" + youtubeRequestBlockCount.ToString(),
                "youtube_script_intervention_count=" + youtubeScriptInterventionCount.ToString(),
                "youtube_ad_intervention_count=" + (youtubeRequestBlockCount + youtubeScriptInterventionCount).ToString(),
                "host_filter_source_kinds=all",
                "request_count_coverage=" + (highRiskMode ? "all_web_resource_source_kinds" : "standard_policy_urls_all_source_kinds"),
                "profile_separate=true",
                "isolated_runtime_test=" + runtimeNewTabTest.ToString().ToLowerInvariant(),
                "sandbox_attestation_complete=false",
                "tab_count=" + tabs.TabPages.Count.ToString(),
                "ready_tab_count=" + browserViews.Count(view => view.CoreWebView2 != null).ToString(),
                "popup_request_count=" + popupRequestCount.ToString(),
                "popup_allowed_count=" + popupAllowedCount.ToString(),
                "popup_blocked_count=" + popupBlockedCount.ToString(),
                "popup_allowed_origin_count=" +
                    productData.Settings.PopupAllowedOrigins.Count.ToString(),
                "popup_default=deny_unsolicited",
                "tab_creation_failure_count=" + tabCreationFailureCount.ToString(),
                "last_sign_in_setup_opened_count=" + lastSignInSetupOpenedCount.ToString(),
                "last_sign_in_setup_failed_count=" + lastSignInSetupFailedCount.ToString(),
                "last_sign_in_setup_skipped_count=" + lastSignInSetupSkippedCount.ToString(),
                "last_sign_in_setup_result=" + lastSignInSetupResult,
                "last_tab_action=" + lastTabAction,
                "last_new_tab_command_source=" + lastNewTabCommandSource,
                "high_risk_mode=" + highRiskMode.ToString().ToLowerInvariant(),
                "bookmarks_count=" + productData.Bookmarks.Count.ToString(),
                "history_count=" + productData.History.Count.ToString(),
                "history_recording_enabled=" + productData.Settings.RecordHistory.ToString().ToLowerInvariant(),
                "address_history_suggestions_enabled=true",
                "search_engine=" + BrowserSearchProviders.NormalizeKey(productData.Settings.SearchEngine),
                "clear_history_on_exit=" + productData.Settings.ClearHistoryOnExit.ToString().ToLowerInvariant(),
                "bookmarks_bar_visible=" + bookmarksBar.Visible.ToString().ToLowerInvariant(),
                "minimize_to_tray_enabled=" + productData.Settings.MinimizeToTray.ToString().ToLowerInvariant(),
                "close_to_tray_enabled=" + productData.Settings.CloseToTray.ToString().ToLowerInvariant(),
                "download_location_prompt=" + productData.Settings.AskDownloadLocation.ToString().ToLowerInvariant(),
                "default_browser_registration_supported=false",
                "blocked_request_count=" + blockedRequestCount.ToString(),
                "native_tracker_block_count=" + nativeTrackerBlockCount.ToString(),
                "tracking_cleanup_count=" + trackingCleanupCount.ToString(),
                "last_navigation_https=" + lastNavigationHttps.ToString().ToLowerInvariant(),
                "host_objects_allowed=false",
                "web_messages_enabled=" + (loginAssistant.Enabled
                    ? "bounded_login_assistant_only"
                    : "false"),
                "password_autosave_enabled=false",
                "general_autofill_enabled=false",
                "permissions_default=deny",
                "elevated=" + elevated.ToString().ToLowerInvariant(),
                "process_id=" + Process.GetCurrentProcess().Id.ToString(),
                "checked_at=" + DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
            };
            try
            {
                File.WriteAllLines(temporary, lines, new UTF8Encoding(false));
                if (File.Exists(evidencePath)) File.Replace(temporary, evidencePath, null);
                else File.Move(temporary, evidencePath);
            }
            finally
            {
                if (File.Exists(temporary)) File.Delete(temporary);
            }
        }

        private void WriteStartupStage(string stage)
        {
            try
            {
                Directory.CreateDirectory(productRoot);
                string path = Path.Combine(productRoot, "startup-state.txt");
                string value = String.Join(
                    Environment.NewLine,
                    new[]
                    {
                        "schema=zsec.browser.startup-state.v1",
                        "version=" + Program.ProductVersion,
                        "stage=" + stage.Replace("\r", " ").Replace("\n", " "),
                        "process_id=" + Process.GetCurrentProcess().Id.ToString(),
                        "checked_at=" + DateTimeOffset.UtcNow.ToString("yyyy-MM-ddTHH:mm:ssZ")
                    }
                ) + Environment.NewLine;
                File.WriteAllText(path, value, new UTF8Encoding(false));
            }
            catch
            {
                // Startup diagnostics must never become a startup dependency.
            }
        }

        private void DisposeBrowserViews(object sender, FormClosedEventArgs args)
        {
            CloseFindBar(false);
            findDelay.Dispose();
            try { vaultService.Lock(); } catch (Exception) { }
            IDisposable disposableVault = vaultService as IDisposable;
            if (disposableVault != null) disposableVault.Dispose();
            youtubeStatusTimer.Stop();
            youtubeStatusTimer.Dispose();
            trayIcon.Visible = false;
            trayIcon.Dispose();
            mainMenu.Dispose();
            addressSuggestionPopup.Dispose();
            downloads.Dispose();
            downloadHost.Dispose();
            foreach (WebView2 view in browserViews.ToArray()) view.Dispose();
            browserViews.Clear();
            pageResponses.Clear();
            youtubeScriptRegistrations.Clear();
            typedNavigationPending.Clear();
            loginRequestIds.Clear();
            loginRequestTracker.Clear();
            blockEvidenceTimer.Dispose();
            tabMutationGate.Dispose();
        }
    }
}
