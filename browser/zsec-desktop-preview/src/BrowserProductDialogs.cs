using System;
using System.Collections.Generic;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace TalkToAI.ZsecBrowserPreview
{
    internal static class BrowserDialogTheme
    {
        internal static Color Background = Color.FromArgb(24, 32, 40);
        internal static Color Surface = Color.FromArgb(40, 53, 65);
        internal static Color Foreground = Color.FromArgb(241, 245, 249);
        internal static Color Muted = Color.FromArgb(184, 197, 208);
        internal static Color Accent = Color.FromArgb(57, 220, 190);
        internal static Color Border = Color.FromArgb(91, 110, 126);

        internal static void Configure(BrowserThemePalette palette)
        {
            if (palette == null) throw new ArgumentNullException("palette");
            Background = palette.Background;
            Surface = palette.Surface;
            Foreground = palette.Foreground;
            Muted = palette.Muted;
            Accent = palette.Accent;
            Border = palette.Border;
        }

        internal static void Apply(Form form)
        {
            form.BackColor = Background;
            form.ForeColor = Foreground;
            form.Font = new Font("Segoe UI", 9F);
            form.StartPosition = FormStartPosition.CenterParent;
            form.ShowIcon = false;
            form.MinimizeBox = false;
        }

        internal static Button Button(string text, string accessibleName)
        {
            Button button = new Button();
            button.Text = text;
            button.AutoSize = true;
            button.MinimumSize = new Size(96, 34);
            button.FlatStyle = FlatStyle.Flat;
            button.FlatAppearance.BorderColor = Border;
            button.BackColor = Surface;
            button.ForeColor = Foreground;
            button.AccessibleName = accessibleName;
            return button;
        }

        internal static Label Description(string text)
        {
            Label label = new Label();
            label.Text = text;
            label.AutoSize = false;
            label.Width = 680;
            label.Height = 42;
            label.ForeColor = Muted;
            label.Margin = new Padding(4, 4, 4, 8);
            return label;
        }

        internal static FlowLayoutPanel PagePanel()
        {
            FlowLayoutPanel panel = new FlowLayoutPanel();
            panel.Dock = DockStyle.Fill;
            panel.FlowDirection = FlowDirection.TopDown;
            panel.WrapContents = false;
            panel.AutoScroll = true;
            panel.Padding = new Padding(16);
            panel.BackColor = Background;
            return panel;
        }

        internal static CheckBox CheckBox(string text, string accessibleName)
        {
            CheckBox box = new CheckBox();
            box.Text = text;
            box.AutoSize = false;
            box.Width = 680;
            box.Height = 32;
            box.ForeColor = Foreground;
            box.AccessibleName = accessibleName;
            return box;
        }

        internal static DataGridView Grid()
        {
            DataGridView grid = new DataGridView();
            grid.Dock = DockStyle.Fill;
            grid.ReadOnly = true;
            grid.AllowUserToAddRows = false;
            grid.AllowUserToDeleteRows = false;
            grid.AllowUserToResizeRows = false;
            grid.AutoSizeColumnsMode = DataGridViewAutoSizeColumnsMode.Fill;
            grid.BackgroundColor = Background;
            grid.GridColor = Color.FromArgb(35, 61, 71);
            grid.BorderStyle = BorderStyle.None;
            grid.RowHeadersVisible = false;
            grid.MultiSelect = false;
            grid.SelectionMode = DataGridViewSelectionMode.FullRowSelect;
            grid.DefaultCellStyle.BackColor = Surface;
            grid.DefaultCellStyle.ForeColor = Foreground;
            grid.DefaultCellStyle.SelectionBackColor = Accent;
            grid.DefaultCellStyle.SelectionForeColor = Background;
            grid.ColumnHeadersDefaultCellStyle.BackColor = Background;
            grid.ColumnHeadersDefaultCellStyle.ForeColor = Foreground;
            grid.EnableHeadersVisualStyles = false;
            return grid;
        }

        internal static void ApplyTabs(TabControl tabs)
        {
            tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
            tabs.BackColor = Background;
            tabs.ForeColor = Foreground;
            tabs.DrawItem += delegate(object sender, DrawItemEventArgs args)
            {
                bool selected = args.Index == tabs.SelectedIndex;
                Color fill = selected ? Surface : Background;
                using (SolidBrush brush = new SolidBrush(fill))
                {
                    args.Graphics.FillRectangle(brush, args.Bounds);
                }
                TextRenderer.DrawText(
                    args.Graphics,
                    tabs.TabPages[args.Index].Text,
                    tabs.Font,
                    args.Bounds,
                    selected ? Accent : Foreground,
                    TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter
                );
            };
        }
    }

    internal sealed class BookmarksDialog : Form
    {
        private readonly BrowserDataStore store;
        private readonly BrowserProductData data;
        private readonly Action<string> openUrl;
        private readonly Action<IWin32Window> openMigration;
        private readonly DataGridView grid;
        private readonly TextBox search;
        private readonly Label resultCount;

        internal BookmarksDialog(
            BrowserDataStore browserStore,
            BrowserProductData productData,
            Action<string> openBookmark, Action<IWin32Window> openMigration
        )
        {
            store = browserStore;
            data = productData;
            openUrl = openBookmark;
            this.openMigration = openMigration;
            Text = "Bookmarks - ZSEC Browser";
            Size = new Size(820, 560);
            MinimumSize = new Size(660, 420);
            BrowserDialogTheme.Apply(this);

            TableLayoutPanel searchPanel = new TableLayoutPanel();
            searchPanel.Dock = DockStyle.Top;
            searchPanel.Height = 52;
            searchPanel.Padding = new Padding(10, 10, 10, 7);
            searchPanel.ColumnCount = 3;
            searchPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            searchPanel.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            searchPanel.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            searchPanel.BackColor = BrowserDialogTheme.Background;
            Label searchLabel = new Label();
            searchLabel.Text = "&Search:";
            searchLabel.AutoSize = true;
            searchLabel.ForeColor = BrowserDialogTheme.Foreground;
            searchLabel.Anchor = AnchorStyles.Left;
            search = new TextBox();
            search.Dock = DockStyle.Fill;
            search.AccessibleName = "Search bookmarks by name, address or domain";
            resultCount = new Label();
            resultCount.ForeColor = BrowserDialogTheme.Muted;
            resultCount.Anchor = AnchorStyles.Left;
            resultCount.AutoSize = true;
            resultCount.AccessibleName = "Bookmark search result count";
            searchPanel.Controls.Add(searchLabel, 0, 0);
            searchPanel.Controls.Add(search, 1, 0);
            searchPanel.Controls.Add(resultCount, 2, 0);

            grid = BrowserDialogTheme.Grid();
            grid.AccessibleName = "Saved bookmarks";
            grid.Columns.Add("Title", "Name");
            grid.Columns.Add("Url", "Address");
            grid.Columns[0].FillWeight = 35;
            grid.Columns[1].FillWeight = 65;
            grid.CellDoubleClick += delegate { OpenSelected(); };
            grid.KeyDown += GridKeyDown;
            search.TextChanged += delegate { RefreshRows(); };
            search.KeyDown += SearchKeyDown;

            FlowLayoutPanel commands = new FlowLayoutPanel();
            commands.Dock = DockStyle.Bottom;
            commands.Height = 52;
            commands.Padding = new Padding(8);
            commands.BackColor = BrowserDialogTheme.Background;
            Button open = BrowserDialogTheme.Button("Open", "Open selected bookmark");
            Button remove = BrowserDialogTheme.Button("Remove", "Remove selected bookmark");
            Button import = BrowserDialogTheme.Button("Import HTML", "Import bookmarks from HTML");
            Button migrate = BrowserDialogTheme.Button("Migration centre", "Import from an installed browser profile");
            Button export = BrowserDialogTheme.Button("Export HTML", "Export bookmarks to HTML");
            Button close = BrowserDialogTheme.Button("Close", "Close bookmarks");
            open.Click += delegate { OpenSelected(); };
            remove.Click += delegate { RemoveSelected(); };
            import.Click += delegate { ImportBookmarks(); };
            migrate.Click += delegate { OpenMigrationCentre(); };
            export.Click += delegate { ExportBookmarks(); };
            close.Click += delegate { Close(); };
            commands.Controls.AddRange(new Control[] { open, remove, import, migrate, export, close });

            Controls.Add(grid);
            Controls.Add(searchPanel);
            Controls.Add(commands);
            AcceptButton = open;
            CancelButton = close;
            KeyPreview = true;
            KeyDown += DialogKeyDown;
            RefreshRows();
            Shown += delegate { search.Focus(); };
        }

        private string SelectedUrl
        {
            get
            {
                if (grid.SelectedRows.Count != 1) return null;
                return grid.SelectedRows[0].Cells[1].Value as string;
            }
        }

        private void RefreshRows()
        {
            string selected = SelectedUrl;
            grid.Rows.Clear();
            IReadOnlyList<BrowserBookmark> matches = BrowserDataStore.SearchBookmarks(
                data.Bookmarks,
                search.Text
            );
            foreach (BrowserBookmark bookmark in matches)
            {
                int index = grid.Rows.Add(bookmark.Title, bookmark.Url);
                grid.Rows[index].Tag = bookmark;
            }
            resultCount.Text = String.IsNullOrWhiteSpace(search.Text)
                ? matches.Count.ToString() + " bookmark(s)"
                : matches.Count.ToString() + " of " + data.Bookmarks.Count.ToString();
            if (!String.IsNullOrWhiteSpace(selected))
            {
                foreach (DataGridViewRow row in grid.Rows)
                    if (String.Equals(row.Cells[1].Value as string, selected, StringComparison.OrdinalIgnoreCase))
                    { row.Selected = true; grid.CurrentCell = row.Cells[0]; break; }
            }
        }

        private void DialogKeyDown(object sender, KeyEventArgs args)
        {
            if (args.Control && args.KeyCode == Keys.F)
            {
                search.Focus();
                search.SelectAll();
                args.Handled = true;
                args.SuppressKeyPress = true;
            }
        }

        private void SearchKeyDown(object sender, KeyEventArgs args)
        {
            if (args.KeyCode == Keys.Down && grid.Rows.Count > 0)
            {
                grid.Focus();
                grid.CurrentCell = grid.Rows[0].Cells[0];
                grid.Rows[0].Selected = true;
                args.Handled = true;
                args.SuppressKeyPress = true;
            }
            else if (args.KeyCode == Keys.Escape && search.TextLength > 0)
            {
                search.Clear();
                args.Handled = true;
                args.SuppressKeyPress = true;
            }
        }

        private void GridKeyDown(object sender, KeyEventArgs args)
        {
            if (args.KeyCode == Keys.Enter)
            {
                OpenSelected();
                args.Handled = true;
                args.SuppressKeyPress = true;
            }
            else if (args.KeyCode == Keys.Delete)
            {
                RemoveSelected();
                args.Handled = true;
                args.SuppressKeyPress = true;
            }
            else if (args.Control && args.KeyCode == Keys.F)
            {
                search.Focus();
                search.SelectAll();
                args.Handled = true;
                args.SuppressKeyPress = true;
            }
        }

        private void OpenSelected()
        {
            string url = SelectedUrl;
            if (String.IsNullOrWhiteSpace(url)) return;
            openUrl(url);
            Close();
        }

        private void RemoveSelected()
        {
            string url = SelectedUrl;
            if (String.IsNullOrWhiteSpace(url)) return;
            try
            {
                store.RemoveBookmark(data, url);
                RefreshRows();
            }
            catch (Exception exception)
            {
                MessageBox.Show(
                    "The bookmark was not removed.\r\n\r\n" + exception.Message,
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning
                );
            }
        }

        private void ImportBookmarks()
        {
            OpenFileDialog picker = new OpenFileDialog();
            picker.Filter = "Bookmark HTML (*.html;*.htm)|*.html;*.htm|All files (*.*)|*.*";
            picker.CheckFileExists = true;
            if (picker.ShowDialog(this) != DialogResult.OK) return;
            try
            {
                int added = store.ImportBookmarksHtml(data, picker.FileName);
                RefreshRows();
                MessageBox.Show(
                    added.ToString() + " bookmark(s) imported.",
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information
                );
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

        private void OpenMigrationCentre()
        {
            openMigration(this);
            RefreshRows();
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
                store.ExportBookmarksHtml(data, picker.FileName);
                MessageBox.Show(
                    "Bookmarks exported to:\r\n" + picker.FileName,
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Information
                );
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
    }

    internal sealed class BrowserPageSourceDialog : Form
    {
        internal BrowserPageSourceDialog(string host, string content, bool original, bool truncated)
        {
            string label = original ? "Page source" : "Rendered page markup";
            Text = label + " · " + host;
            Size = new Size(900, 650);
            MinimumSize = new Size(450, 280);
            BrowserDialogTheme.Apply(this);
            var sourceText = new RichTextBox
            {
                Dock = DockStyle.Fill,
                ReadOnly = true,
                WordWrap = false,
                DetectUrls = false,
                ScrollBars = RichTextBoxScrollBars.Both,
                BackColor = BrowserDialogTheme.Background,
                ForeColor = BrowserDialogTheme.Foreground,
                Font = new Font("Consolas", 10F),
                AccessibleName = label,
                Text = content
            };
            var footer = new FlowLayoutPanel
            {
                AutoSize = true, Dock = DockStyle.Bottom, FlowDirection = FlowDirection.RightToLeft
            };
            Button close = BrowserDialogTheme.Button("Close", "Close the source viewer");
            close.DialogResult = DialogResult.Cancel;
            footer.Controls.Add(close);
            if (truncated)
                footer.Controls.Add(BrowserDialogTheme.Description("Showing the first 1,000,000 characters."));
            Controls.Add(sourceText);
            Controls.Add(footer);
            CancelButton = close;
            ActiveControl = sourceText;
        }
    }

    internal sealed class BrowserConnectionReport : Form
    {
        internal BrowserConnectionReport(string documentResult, string errors, bool reporting, bool workerBypassed)
        {
            Text = "Gmail connection check";
            Size = new Size(585, 330);
            MinimumSize = new Size(480, 260);
            BrowserDialogTheme.Apply(this);
            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(14), RowCount = 3 };
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.Controls.Add(BrowserDialogTheme.Description(
                "Check whether your inbox refreshed. This local report lists the document status and browser errors from this tab."), 0, 0);
            var report = new TextBox
            {
                Multiline = true,
                ReadOnly = true,
                Dock = DockStyle.Fill,
                ScrollBars = ScrollBars.Vertical,
                AccessibleName = "Gmail connection report",
                BackColor = BrowserDialogTheme.Background,
                ForeColor = BrowserDialogTheme.Foreground,
                Text = documentResult + Environment.NewLine +
                    (workerBypassed ? "Fresh reload bypassed cached service worker responses." :
                        "Service worker bypass unavailable on this reload.") + Environment.NewLine +
                    (reporting ? errors : "Browser network error reporting was unavailable.")
            };
            layout.Controls.Add(report, 0, 1);
            var buttons = new FlowLayoutPanel { AutoSize = true, Dock = DockStyle.Fill, FlowDirection = FlowDirection.RightToLeft };
            Button close = BrowserDialogTheme.Button("Close", "Close the connection check");
            close.DialogResult = DialogResult.OK;
            Button copy = BrowserDialogTheme.Button("Copy report", "Copy the connection status and error codes");
            copy.Click += delegate
            {
                try { Clipboard.SetText(report.Text); }
                catch (System.Runtime.InteropServices.ExternalException) { report.SelectAll(); report.Focus(); }
            };
            buttons.Controls.AddRange(new Control[] { close, copy });
            layout.Controls.Add(buttons, 0, 2);
            Controls.Add(layout);
            AcceptButton = close;
            CancelButton = close;
        }
    }

    internal sealed class BrowserMigrationDialog : Form
    {
        private readonly BrowserDataStore store;
        private readonly BrowserProductData data;
        private readonly Func<IList<string>, Task<int>> openTabs;
        private readonly ComboBox profiles;
        private readonly DataGridView preview;
        private readonly TextBox search;
        private readonly Label status;
        private readonly Button import;
        private readonly Button open;
        private readonly HashSet<BrowserMigrationItem> selected = new HashSet<BrowserMigrationItem>();
        private BrowserMigrationPlan plan;
        private int previewGeneration;
        private bool changingRows;
        private bool openingTabs;

        internal BrowserMigrationDialog(BrowserDataStore store, BrowserProductData data,
            Func<IList<string>, Task<int>> openTabs)
        {
            this.store = store;
            this.data = data;
            this.openTabs = openTabs;
            Text = "Import from another browser";
            Size = new Size(900, 600);
            MinimumSize = new Size(740, 480);
            BrowserDialogTheme.Apply(this);

            var layout = new TableLayoutPanel { Dock = DockStyle.Fill, Padding = new Padding(15), ColumnCount = 1, RowCount = 5 };
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            profiles = new ComboBox
            {
                DropDownStyle = ComboBoxStyle.DropDownList, Width = 260, AccessibleName = "Source browser profile",
                Margin = new Padding(3, 6, 6, 3)
            };
            profiles.SelectedIndexChanged += async delegate
            {
                var profile = profiles.SelectedItem as BrowserMigrationProfile;
                if (profile != null) await PreviewAsync(profile);
                else ResetPreview();
            };
            Button scan = BrowserDialogTheme.Button("Rescan", "Rescan installed browser profiles");
            scan.Click += delegate { Discover(); };
            Button choose = BrowserDialogTheme.Button("Choose export…", "Choose bookmarks HTML or history JSON");
            choose.Click += async delegate { await ChooseExportAsync(); };
            layout.Controls.Add(CommandRow(profiles, scan, choose), 0, 0);

            var searchLabel = new Label
            {
                Text = "Find items", AutoSize = true, ForeColor = BrowserDialogTheme.Muted,
                Margin = new Padding(3, 8, 3, 3)
            };
            search = new TextBox
            {
                Width = 250, AccessibleName = "Find items by type, name or address", Margin = new Padding(3, 5, 6, 3)
            };
            search.TextChanged += delegate { RefreshRows(); };
            Button selectVisible = BrowserDialogTheme.Button("Select visible", "Select items matching the search");
            Button clear = BrowserDialogTheme.Button("Clear selection", "Uncheck all import items");
            selectVisible.Click += delegate
            {
                foreach (DataGridViewRow row in preview.Rows) selected.Add((BrowserMigrationItem)row.Tag);
                RefreshRows();
            };
            clear.Click += delegate { selected.Clear(); RefreshRows(); };
            layout.Controls.Add(CommandRow(searchLabel, search, selectVisible, clear), 0, 1);

            preview = BrowserDialogTheme.Grid();
            preview.AccessibleName = "Browser import preview";
            preview.ReadOnly = false;
            preview.Columns.Add(new DataGridViewCheckBoxColumn
            {
                Name = "Selected", HeaderText = "Include", AutoSizeMode = DataGridViewAutoSizeColumnMode.AllCells
            });
            preview.Columns.Add("Kind", "Type");
            preview.Columns.Add("Title", "Name");
            preview.Columns.Add("Url", "Address");
            for (int i = 1; i < preview.Columns.Count; i++) preview.Columns[i].ReadOnly = true;
            preview.Columns[1].FillWeight = 15;
            preview.Columns[2].FillWeight = 30;
            preview.Columns[3].FillWeight = 55;
            preview.CurrentCellDirtyStateChanged += delegate
            {
                if (preview.IsCurrentCellDirty && preview.CurrentCell is DataGridViewCheckBoxCell)
                    preview.CommitEdit(DataGridViewDataErrorContexts.Commit);
            };
            preview.CellValueChanged += delegate(object sender, DataGridViewCellEventArgs args)
            {
                if (changingRows || args.RowIndex < 0 || args.ColumnIndex != 0) return;
                var row = preview.Rows[args.RowIndex];
                var item = row.Tag as BrowserMigrationItem;
                if (item == null) return;
                if (Equals(row.Cells[0].Value, true)) selected.Add(item);
                else selected.Remove(item);
                UpdateActions();
            };
            layout.Controls.Add(preview, 0, 2);

            status = BrowserDialogTheme.Description("");
            status.AutoSize = true;
            status.MaximumSize = new Size(660, 0);
            status.Margin = new Padding(3, 8, 3, 5);
            layout.Controls.Add(status, 0, 3);
            Button close = BrowserDialogTheme.Button("Close", "Close browser import");
            close.DialogResult = DialogResult.Cancel;
            import = BrowserDialogTheme.Button("Import selected", "Add checked bookmarks and history to ZSEC");
            open = BrowserDialogTheme.Button("Open as tabs", "Open checked bookmarks or tab addresses in new ZSEC tabs");
            import.Click += delegate { Import(); };
            open.Click += async delegate { await OpenTabsAsync(); };
            var commands = CommandRow(close, import, open);
            commands.FlowDirection = FlowDirection.RightToLeft;
            layout.Controls.Add(commands, 0, 4);
            Controls.Add(layout);
            CancelButton = close;
            Discover();
        }

        private static FlowLayoutPanel CommandRow(params Control[] controls)
        {
            var row = new FlowLayoutPanel { Dock = DockStyle.Fill, AutoSize = true };
            row.Controls.AddRange(controls);
            return row;
        }

        private void ResetPreview()
        {
            previewGeneration++;
            plan = null;
            selected.Clear();
            RefreshRows();
        }

        private void Discover()
        {
            ResetPreview();
            profiles.Items.Clear();
            profiles.Items.Add("Choose a browser profile");
            try
            {
                foreach (var profile in BrowserMigrationPolicy.DiscoverInstalledProfiles())
                    profiles.Items.Add(profile);
                status.Text = profiles.Items.Count == 1 ? "No supported profiles found. Choose an export file." :
                    "Choose a profile or a bookmarks HTML or history JSON export.";
            }
            catch (Exception exception) when (exception is IOException || exception is UnauthorizedAccessException)
            {
                status.Text = "The installed profiles could not be listed. You can still choose an export.";
            }
            profiles.SelectedIndex = 0;
        }

        private async Task ChooseExportAsync()
        {
            using (var picker = new OpenFileDialog
            {
                Title = "Choose a browser data export",
                Filter = "Supported exports (*.html;*.htm;*.json)|*.html;*.htm;*.json",
                CheckFileExists = true
            })
            {
                if (picker.ShowDialog(this) != DialogResult.OK) return;
                var source = new BrowserMigrationProfile { Browser = "File", Name = Path.GetFileName(picker.FileName) };
                if (String.Equals(Path.GetExtension(picker.FileName), ".json", StringComparison.OrdinalIgnoreCase))
                    source.HistoryPath = picker.FileName;
                else
                    source.BookmarkPath = picker.FileName;
                profiles.SelectedIndex = 0;
                await PreviewAsync(source);
            }
        }

        private async Task PreviewAsync(BrowserMigrationProfile profile)
        {
            ResetPreview();
            int generation = previewGeneration;
            status.Text = "Reading " + profile.DisplayName + "…";
            var existingBookmarks = data.Bookmarks.ToList();
            var existingHistory = data.History.ToList();
            bool historyEnabled = data.Settings.RecordHistory && !data.Settings.NativeStrictMode;
            var result = await Task.Run(() =>
                BrowserMigrationPolicy.Preview(profile, existingBookmarks, existingHistory, historyEnabled));
            if (IsDisposed || generation != previewGeneration) return;
            plan = result;
            foreach (var item in plan.Items.Where(item => item.Kind == "bookmark")) selected.Add(item);
            status.Text = plan.BookmarkCount + " bookmarks · " + plan.HistoryCount + " history · " +
                plan.TabCount + " tabs · " + plan.DuplicateCount + " duplicates skipped";
            if (!historyEnabled) status.Text += ". History import is off in your current privacy settings.";
            if (plan.Warnings.Count > 0) status.Text += ". " + String.Join(" ", plan.Warnings);
            if (selected.Count == 0 && historyEnabled && plan.HistoryCount > 0)
                status.Text += ". Check entries to include them.";
            RefreshRows();
        }

        private void RefreshRows()
        {
            changingRows = true;
            try
            {
                preview.Rows.Clear();
                if (plan != null)
                {
                    string query = search.Text.Trim();
                    foreach (var item in plan.Items.Where(item => Matches(item, query)))
                    {
                        int index = preview.Rows.Add(selected.Contains(item), item.Kind, item.Title, item.Url);
                        preview.Rows[index].Tag = item;
                    }
                }
            }
            finally { changingRows = false; }
            UpdateActions();
        }

        private static bool Matches(BrowserMigrationItem item, string query)
        {
            return query.Length == 0 || item.Title.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
                item.Url.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0 ||
                item.Kind.IndexOf(query, StringComparison.OrdinalIgnoreCase) >= 0;
        }

        private void UpdateActions()
        {
            int count = selected.Count(item => item.Kind == "bookmark" || item.Kind == "history");
            import.Enabled = count > 0;
            import.Text = count > 0 ? "Import selected (" + count + ")" : "Import selected";
            open.Enabled = !openingTabs && selected.Any(item => item.Kind == "bookmark" || item.Kind == "tab");
        }

        private void Import()
        {
            if (plan == null) return;
            try
            {
                var result = store.ImportMigrationData(data, plan.Items.Where(selected.Contains));
                status.Text = "Imported " + result.Bookmarks + " bookmarks and " + result.History + " history entries.";
            }
            catch (Exception exception) when (exception is IOException ||
                exception is UnauthorizedAccessException || exception is InvalidOperationException)
            {
                status.Text = "The selected data could not be saved. Your selection is still available.";
            }
        }

        private async Task OpenTabsAsync()
        {
            if (plan == null || openingTabs) return;
            var urls = plan.Items.Where(item => selected.Contains(item) &&
                (item.Kind == "bookmark" || item.Kind == "tab")).Select(item => item.Url).Distinct().ToList();
            if (urls.Count == 0) return;
            openingTabs = true;
            UpdateActions();
            try
            {
                int opened = await openTabs(urls);
                if (!IsDisposed)
                    status.Text = "Opened " + opened + " of " + urls.Count + " selected addresses in new tabs.";
            }
            finally
            {
                openingTabs = false;
                if (!IsDisposed) UpdateActions();
            }
        }
    }

    internal sealed class BrowserSignInMigrationDialog : Form
    {
        private readonly IList<BrowserSignInCandidate> candidates;
        private readonly DataGridView grid;
        private readonly TextBox search;
        private readonly Label status;
        private readonly int maximumSelection;
        private readonly HashSet<string> selected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        internal BrowserSignInMigrationDialog(IList<BrowserSignInCandidate> available, int maximumSites)
        {
            candidates = available ?? new List<BrowserSignInCandidate>();
            maximumSelection = Math.Max(0, Math.Min(
                BrowserSignInMigrationPolicy.MaximumBatchSize,
                maximumSites
            ));
            SelectedOrigins = new List<string>();
            OpenInSystemBrowser = false;
            Text = "Open sign-in sites - ZSEC Browser";
            Size = new Size(900, 620);
            MinimumSize = new Size(720, 500);
            BrowserDialogTheme.Apply(this);

            TableLayoutPanel introduction = new TableLayoutPanel();
            introduction.Dock = DockStyle.Top;
            introduction.Height = 126;
            introduction.Padding = new Padding(14, 12, 14, 4);
            introduction.ColumnCount = 1;
            introduction.RowCount = 3;
            introduction.BackColor = BrowserDialogTheme.Background;
            Label title = new Label();
            title.Text = "Choose account sites to open";
            title.Font = new Font("Segoe UI Semibold", 15F);
            title.ForeColor = BrowserDialogTheme.Foreground;
            title.AutoSize = true;
            Label explanation = BrowserDialogTheme.Description(
                "Suggestions come only from ZSEC bookmarks/history and a reviewed built-in list; no source browser is scanned. " +
                "Choose ZSEC tabs or your Windows default browser. Some identity providers block sign-in inside embedded browsers. " +
                "Sessions stay separate: ZSEC never copies cookies, login state, tokens, form data or passwords."
            );
            explanation.Width = 820;
            explanation.Height = 52;
            TableLayoutPanel searchRow = new TableLayoutPanel();
            searchRow.Dock = DockStyle.Fill;
            searchRow.ColumnCount = 2;
            searchRow.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            searchRow.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100F));
            Label searchLabel = new Label { Text = "&Search:", AutoSize = true, Anchor = AnchorStyles.Left, ForeColor = BrowserDialogTheme.Foreground };
            search = new TextBox { Dock = DockStyle.Fill, AccessibleName = "Search account sites by name, HTTPS origin or source" };
            search.TextChanged += delegate { RefreshRows(); };
            searchRow.Controls.Add(searchLabel, 0, 0);
            searchRow.Controls.Add(search, 1, 0);
            introduction.Controls.Add(title, 0, 0);
            introduction.Controls.Add(explanation, 0, 1);
            introduction.Controls.Add(searchRow, 0, 2);

            grid = BrowserDialogTheme.Grid();
            grid.AccessibleName = "Account sites available for sign-in setup";
            grid.MultiSelect = true;
            DataGridViewCheckBoxColumn choose = new DataGridViewCheckBoxColumn();
            choose.Name = "Choose";
            choose.HeaderText = "Open";
            choose.FillWeight = 10;
            grid.Columns.Add(choose);
            grid.Columns.Add("Name", "Site");
            grid.Columns.Add("Origin", "HTTPS origin to open");
            grid.Columns.Add("Source", "Found from");
            grid.Columns[1].FillWeight = 25;
            grid.Columns[2].FillWeight = 45;
            grid.Columns[3].FillWeight = 20;
            grid.CurrentCellDirtyStateChanged += delegate
            {
                if (grid.IsCurrentCellDirty) grid.CommitEdit(DataGridViewDataErrorContexts.Commit);
            };
            grid.CellValueChanged += delegate(object sender, DataGridViewCellEventArgs args)
            {
                if (args.RowIndex < 0 || args.ColumnIndex != 0) return;
                DataGridViewRow row = grid.Rows[args.RowIndex];
                BrowserSignInCandidate candidate = row.Tag as BrowserSignInCandidate;
                if (candidate == null) return;
                if (Convert.ToBoolean(row.Cells[0].Value))
                {
                    if (selected.Count >= maximumSelection && !selected.Contains(candidate.Origin))
                    {
                        row.Cells[0].Value = false;
                        status.Text = "The available-tab limit allows " + maximumSelection.ToString() + " selection(s).";
                        return;
                    }
                    selected.Add(candidate.Origin);
                }
                else selected.Remove(candidate.Origin);
                UpdateStatus();
            };

            FlowLayoutPanel commands = new FlowLayoutPanel();
            commands.Dock = DockStyle.Bottom;
            commands.Height = 112;
            commands.Padding = new Padding(10, 8, 10, 8);
            commands.BackColor = BrowserDialogTheme.Background;
            Button selectVisible = BrowserDialogTheme.Button("Select visible", "Select every visible account site");
            Button clear = BrowserDialogTheme.Button("Clear", "Clear all selected account sites");
            Button open = BrowserDialogTheme.Button("Review and open", "Confirm and open selected HTTPS account sites");
            Button openExternal = BrowserDialogTheme.Button(
                "Use Windows browser",
                "Open only the selected HTTPS account origins in the Windows default browser"
            );
            Button cancel = BrowserDialogTheme.Button("Cancel", "Close without opening account sites");
            status = BrowserDialogTheme.Description(String.Empty);
            status.Width = 820;
            status.Height = 26;
            selectVisible.Click += delegate { SetVisibleSelection(true); };
            clear.Click += delegate { selected.Clear(); RefreshRows(); };
            open.Click += delegate { ConfirmSelection(false); };
            openExternal.Click += delegate { ConfirmSelection(true); };
            cancel.Click += delegate { DialogResult = DialogResult.Cancel; Close(); };
            commands.Controls.AddRange(new Control[] { selectVisible, clear, open, openExternal, cancel, status });

            Controls.Add(grid);
            Controls.Add(introduction);
            Controls.Add(commands);
            AcceptButton = open;
            CancelButton = cancel;
            Shown += delegate { search.Focus(); };
            RefreshRows();
        }

        internal List<string> SelectedOrigins { get; private set; }
        internal bool OpenInSystemBrowser { get; private set; }

        private void RefreshRows()
        {
            IList<BrowserSignInCandidate> visible = BrowserSignInMigrationPolicy.FilterCandidates(candidates, search.Text);
            grid.Rows.Clear();
            foreach (BrowserSignInCandidate candidate in visible)
            {
                int index = grid.Rows.Add(
                    selected.Contains(candidate.Origin),
                    candidate.DisplayName,
                    candidate.Origin,
                    candidate.Source
                );
                grid.Rows[index].Tag = candidate;
            }
            UpdateStatus();
        }

        private void SetVisibleSelection(bool value)
        {
            foreach (DataGridViewRow row in grid.Rows)
            {
                BrowserSignInCandidate candidate = row.Tag as BrowserSignInCandidate;
                if (candidate == null) continue;
                if (value)
                {
                    if (selected.Contains(candidate.Origin)) continue;
                    if (selected.Count < maximumSelection) selected.Add(candidate.Origin);
                }
                else selected.Remove(candidate.Origin);
            }
            RefreshRows();
        }

        private void UpdateStatus()
        {
            if (status == null) return;
            status.Text = selected.Count.ToString() + " of " + maximumSelection.ToString() +
                " maximum selected · " + grid.Rows.Count.ToString() + " visible";
        }

        private void ConfirmSelection(bool openInSystemBrowser)
        {
            IList<BrowserSignInCandidate> validated = BrowserSignInMigrationPolicy.ValidateSelection(
                candidates.Where(candidate => candidate != null && selected.Contains(candidate.Origin))
            );
            List<string> safe = validated
                .Select(candidate => candidate.Origin)
                .Take(maximumSelection)
                .ToList();
            if (safe.Count == 0)
            {
                status.Text = "Select at least one HTTPS account site.";
                return;
            }
            string preview = String.Join("\r\n", safe.Select(value => "• " + value));
            string destination = openInSystemBrowser
                ? "your Windows default browser"
                : "new ZSEC tabs";
            string sessionNote = openInSystemBrowser
                ? "The sites may allow sign-in in a full browser. Their cookies and login state stay in that browser and will not be available inside ZSEC."
                : "Some identity providers block sign-in inside embedded browsers. ZSEC cookies and login state remain separate from other browsers.";
            DialogResult confirmed = MessageBox.Show(
                "Open these " + safe.Count.ToString() + " HTTPS account site(s) in " + destination + "?\r\n\r\n" +
                preview + "\r\n\r\nOnly these origins will open. " + sessionNote,
                "Confirm sign-in sites",
                MessageBoxButtons.YesNo,
                MessageBoxIcon.Question
            );
            if (confirmed != DialogResult.Yes) return;
            SelectedOrigins = safe;
            OpenInSystemBrowser = openInSystemBrowser;
            DialogResult = DialogResult.OK;
            Close();
        }
    }

    internal sealed class TabSearchDialog : Form
    {
        internal sealed class Entry
        {
            internal TabPage Page { get; private set; }
            private readonly string title;
            private readonly string host;

            internal Entry(TabPage page, string title, string host)
            {
                Page = page;
                this.title = title;
                this.host = host;
            }

            internal bool Matches(string term)
            {
                return title.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0 ||
                    host.IndexOf(term, StringComparison.OrdinalIgnoreCase) >= 0;
            }

            public override string ToString()
            {
                return host.Length == 0 ? title : title + "  \u2014  " + host;
            }
        }

        private readonly Entry[] entries;
        private readonly TextBox query;
        private readonly ListBox matches;
        private readonly Label status;
        private readonly Button switchTab;

        internal TabPage SelectedPage
        {
            get
            {
                Entry entry = matches.SelectedItem as Entry;
                return entry == null ? null : entry.Page;
            }
        }

        internal TabSearchDialog(Entry[] entries, TabPage activePage)
        {
            this.entries = entries;
            Text = "Search open tabs";
            BrowserDialogTheme.Apply(this);
            ShowInTaskbar = false;
            MaximizeBox = false;
            ClientSize = new Size(570, 335);
            MinimumSize = new Size(405, 275);

            TableLayoutPanel layout = new TableLayoutPanel
            {
                ColumnCount = 1, RowCount = 4, Dock = DockStyle.Fill, Padding = new Padding(16)
            };
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));
            layout.RowStyles.Add(new RowStyle(SizeType.Percent, 100));
            layout.RowStyles.Add(new RowStyle(SizeType.AutoSize));

            Label prompt = new Label
            {
                Text = "Search by page title or site",
                AutoSize = true,
                Margin = new Padding(3, 0, 3, 7)
            };
            query = new TextBox
            {
                Dock = DockStyle.Top,
                AccessibleName = prompt.Text,
                BackColor = BrowserDialogTheme.Surface,
                ForeColor = BrowserDialogTheme.Foreground,
                Margin = new Padding(3, 0, 3, 10)
            };
            matches = new ListBox
            {
                Dock = DockStyle.Fill,
                BackColor = BrowserDialogTheme.Surface,
                ForeColor = BrowserDialogTheme.Foreground,
                AccessibleName = "Matching open tabs",
                HorizontalScrollbar = true,
                IntegralHeight = false
            };
            FlowLayoutPanel footer = new FlowLayoutPanel
            {
                Dock = DockStyle.Fill, AutoSize = true, WrapContents = false,
                FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(0, 6, 0, 0)
            };
            Button close = BrowserDialogTheme.Button("Cancel", "Close tab search");
            close.DialogResult = DialogResult.Cancel;
            switchTab = BrowserDialogTheme.Button("Switch tab", "Switch to the selected tab");
            switchTab.DialogResult = DialogResult.OK;
            status = new Label
            {
                AutoSize = true, ForeColor = BrowserDialogTheme.Muted, Margin = new Padding(10, 12, 0, 0)
            };
            footer.Controls.Add(switchTab);
            footer.Controls.Add(close);
            footer.Controls.Add(status);
            layout.Controls.Add(prompt, 0, 0);
            layout.Controls.Add(query, 0, 1);
            layout.Controls.Add(matches, 0, 2);
            layout.Controls.Add(footer, 0, 3);
            Controls.Add(layout);

            AcceptButton = switchTab;
            CancelButton = close;
            query.TextChanged += delegate { RefreshMatches(null); };
            query.KeyDown += delegate(object sender, KeyEventArgs args)
            {
                if (args.KeyCode != Keys.Down && args.KeyCode != Keys.Up) return;
                if (matches.Items.Count == 0) return;
                int delta = args.KeyCode == Keys.Down ? 1 : -1;
                matches.SelectedIndex = (matches.SelectedIndex + delta + matches.Items.Count) % matches.Items.Count;
                args.SuppressKeyPress = true;
            };
            matches.MouseDoubleClick += delegate(object sender, MouseEventArgs args)
            {
                if (matches.IndexFromPoint(args.Location) >= 0) DialogResult = DialogResult.OK;
            };
            Shown += delegate { query.Focus(); };
            RefreshMatches(activePage);
        }

        private void RefreshMatches(TabPage preferred)
        {
            string[] terms = query.Text.Split((char[])null, StringSplitOptions.RemoveEmptyEntries);
            Entry[] filtered = entries.Where(entry => terms.All(entry.Matches)).ToArray();
            matches.BeginUpdate();
            try
            {
                matches.Items.Clear();
                matches.Items.AddRange(filtered);
                if (filtered.Length > 0)
                {
                    int preferredIndex = Array.FindIndex(filtered, entry => entry.Page == preferred);
                    matches.SelectedIndex = Math.Max(0, preferredIndex);
                }
            }
            finally { matches.EndUpdate(); }
            switchTab.Enabled = filtered.Length > 0;
            status.Text = filtered.Length == 0 ? "No matching tabs" :
                filtered.Length == 1 ? "1 matching tab" : filtered.Length + " matching tabs";
        }
    }

    internal sealed class HistoryDialog : Form
    {
        private readonly BrowserDataStore store;
        private readonly BrowserProductData data;
        private readonly Action<string> openUrl;
        private readonly DataGridView grid;

        internal HistoryDialog(
            BrowserDataStore browserStore,
            BrowserProductData productData,
            Action<string> openHistory
        )
        {
            store = browserStore;
            data = productData;
            openUrl = openHistory;
            Text = "History - ZSEC Browser";
            Size = new Size(900, 600);
            MinimumSize = new Size(700, 440);
            BrowserDialogTheme.Apply(this);

            grid = BrowserDialogTheme.Grid();
            grid.AccessibleName = "Browsing history";
            grid.Columns.Add("Visited", "Visited (UTC)");
            grid.Columns.Add("Title", "Page");
            grid.Columns.Add("Url", "Address");
            grid.Columns[0].FillWeight = 22;
            grid.Columns[1].FillWeight = 28;
            grid.Columns[2].FillWeight = 50;
            grid.CellDoubleClick += delegate { OpenSelected(); };

            FlowLayoutPanel commands = new FlowLayoutPanel();
            commands.Dock = DockStyle.Bottom;
            commands.Height = 52;
            commands.Padding = new Padding(8);
            commands.BackColor = BrowserDialogTheme.Background;
            Button open = BrowserDialogTheme.Button("Open", "Open selected history entry");
            Button clear = BrowserDialogTheme.Button("Clear history", "Clear all local browsing history");
            Button close = BrowserDialogTheme.Button("Close", "Close history");
            open.Click += delegate { OpenSelected(); };
            clear.Click += delegate { ClearHistory(); };
            close.Click += delegate { Close(); };
            commands.Controls.AddRange(new Control[] { open, clear, close });

            Controls.Add(grid);
            Controls.Add(commands);
            AcceptButton = open;
            CancelButton = close;
            RefreshRows();
        }

        private void RefreshRows()
        {
            grid.Rows.Clear();
            foreach (BrowserHistoryEntry entry in data.History)
            {
                grid.Rows.Add(entry.VisitedAtUtc, entry.Title, entry.Url);
            }
        }

        private void OpenSelected()
        {
            if (grid.SelectedRows.Count != 1) return;
            string url = grid.SelectedRows[0].Cells[2].Value as string;
            if (String.IsNullOrWhiteSpace(url)) return;
            openUrl(url);
            Close();
        }

        private void ClearHistory()
        {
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
                store.ClearHistory(data);
                RefreshRows();
            }
            catch (Exception exception)
            {
                MessageBox.Show(
                    "History was not cleared.\r\n\r\n" + exception.Message,
                    "ZSEC Browser",
                    MessageBoxButtons.OK,
                    MessageBoxIcon.Warning
                );
            }
        }
    }

    internal sealed class SettingsDialog : Form
    {
        private readonly BrowserSettings working;
        private readonly BrowserRuntimeSnapshot runtime;
        private ComboBox startupMode;
        private TextBox customStartup;
        private CheckBox recordHistory;
        private CheckBox clearHistoryOnExit;
        private CheckBox showBookmarksBar;
        private CheckBox minimizeToTray;
        private CheckBox closeToTray;
        private CheckBox askDownloadLocation;
        private TextBox downloadDirectory;
        private CheckBox nativeStrictMode;
        private CheckBox blockYoutubeAds;
        private ComboBox searchEngine;
        private CheckBox askToSavePasswords;
        private CheckBox autofillPasswords;
        private ComboBox themeChoice;
        private ComboBox accentChoice;

        internal bool ClearHistoryRequested { get; private set; }
        internal bool OpenShieldsRequested { get; private set; }
        internal bool OpenPasswordsRequested { get; private set; }

        internal BrowserSettings Result
        {
            get { return working.Copy(); }
        }

        internal SettingsDialog(BrowserSettings settings, BrowserRuntimeSnapshot snapshot)
        {
            working = settings.Copy();
            runtime = snapshot;
            Text = "Settings - ZSEC Browser";
            Size = new Size(820, 640);
            MinimumSize = new Size(700, 520);
            BrowserDialogTheme.Apply(this);

            TabControl categories = new TabControl();
            categories.Dock = DockStyle.Fill;
            categories.AccessibleName = "ZSEC Browser settings categories";
            BrowserDialogTheme.ApplyTabs(categories);
            categories.TabPages.Add(BuildPrivacyPage());
            categories.TabPages.Add(BuildPermissionsPage());
            categories.TabPages.Add(BuildShieldsPage());
            categories.TabPages.Add(BuildPasswordsPage());
            categories.TabPages.Add(BuildStartupPage());
            categories.TabPages.Add(BuildAppearancePage());
            categories.TabPages.Add(BuildDownloadsPage());
            categories.TabPages.Add(BuildDefaultBehaviorPage());

            FlowLayoutPanel footer = new FlowLayoutPanel();
            footer.Dock = DockStyle.Bottom;
            footer.Height = 54;
            footer.FlowDirection = FlowDirection.RightToLeft;
            footer.Padding = new Padding(8);
            footer.BackColor = BrowserDialogTheme.Background;
            Button save = BrowserDialogTheme.Button("Save", "Save ZSEC Browser settings");
            Button cancel = BrowserDialogTheme.Button("Cancel", "Cancel settings changes");
            save.Click += SaveSettings;
            cancel.DialogResult = DialogResult.Cancel;
            footer.Controls.Add(save);
            footer.Controls.Add(cancel);

            Controls.Add(categories);
            Controls.Add(footer);
            AcceptButton = save;
            CancelButton = cancel;
        }

        private TabPage BuildPrivacyPage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            panel.Controls.Add(BrowserDialogTheme.Description(
                "Browsing history is stored only in this Windows account under the ZSEC Browser product folder. ZSEC does not add cloud history sync or telemetry in this Community build."
            ));
            recordHistory = BrowserDialogTheme.CheckBox(
                "Save local browsing history",
                "Save local browsing history"
            );
            recordHistory.Checked = working.RecordHistory;
            clearHistoryOnExit = BrowserDialogTheme.CheckBox(
                "Clear local history on clean exit",
                "Clear local history on clean exit"
            );
            clearHistoryOnExit.Checked = working.ClearHistoryOnExit;
            Button clear = BrowserDialogTheme.Button("Clear history now", "Clear browsing history now");
            clear.Click += delegate
            {
                ClearHistoryRequested = true;
                clear.Enabled = false;
                clear.Text = "History will be cleared";
            };
            panel.Controls.Add(recordHistory);
            panel.Controls.Add(clearHistoryOnExit);
            panel.Controls.Add(clear);
            panel.Controls.Add(BrowserDialogTheme.Description(
                "Default search engine for words entered in the address bar. The selected provider receives the query and network metadata; ZSEC does not proxy searches in this build."
            ));
            searchEngine = new ComboBox();
            searchEngine.DropDownStyle = ComboBoxStyle.DropDownList;
            searchEngine.Width = 360;
            searchEngine.AccessibleName = "Default address bar search engine";
            foreach (BrowserSearchProvider provider in BrowserSearchProviders.All)
            {
                searchEngine.Items.Add(provider);
                if (provider.Key == BrowserSearchProviders.NormalizeKey(working.SearchEngine))
                {
                    searchEngine.SelectedIndex = searchEngine.Items.Count - 1;
                }
            }
            searchEngine.DisplayMember = "Name";
            if (searchEngine.SelectedIndex < 0) searchEngine.SelectedIndex = 0;
            panel.Controls.Add(searchEngine);
            panel.Controls.Add(BrowserDialogTheme.Description(
                "Native tracking-parameter cleanup and Microsoft Balanced tracking prevention remain enabled. Clearing history does not delete bookmarks or the WebView2 profile."
            ));
            return Page("Privacy", panel);
        }

        private TabPage BuildPermissionsPage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            panel.Controls.Add(BrowserDialogTheme.Description(
                "Camera and microphone access ask for your approval on the active HTTPS site in Standard mode. Each approval is for the current request. Location, notifications and other site permission requests stay blocked."
            ));
            Label defaultPolicy = BrowserDialogTheme.Description(
                "Popup default: block unsolicited windows. User-clicked login popups for reviewed HTTPS services are allowed in normal mode. Other sites need an exact HTTPS permission from the main menu."
            );
            defaultPolicy.Height = 52;
            defaultPolicy.AccessibleName = "Default popup and login compatibility policy";
            panel.Controls.Add(defaultPolicy);

            Label allowedHeading = BrowserDialogTheme.Description(
                "Exact HTTPS sites allowed to request popup tabs"
            );
            allowedHeading.Height = 28;
            allowedHeading.ForeColor = BrowserDialogTheme.Foreground;
            allowedHeading.Font = new Font("Segoe UI Semibold", 10F, FontStyle.Bold);
            allowedHeading.AccessibleName = "Allowed popup sites heading";
            panel.Controls.Add(allowedHeading);

            ListBox allowedOrigins = new ListBox();
            allowedOrigins.Width = 680;
            allowedOrigins.Height = 150;
            allowedOrigins.IntegralHeight = false;
            allowedOrigins.SelectionMode = SelectionMode.One;
            allowedOrigins.BackColor = BrowserDialogTheme.Surface;
            allowedOrigins.ForeColor = BrowserDialogTheme.Foreground;
            allowedOrigins.BorderStyle = BorderStyle.None;
            allowedOrigins.AccessibleName = "Exact HTTPS sites allowed to request popup tabs";
            allowedOrigins.AccessibleDescription =
                "Select an exact HTTPS origin to remove its popup permission. Press Delete to remove the selected origin.";
            working.PopupAllowedOrigins = BrowserPopupPolicy.NormalizeAllowedOrigins(
                working.PopupAllowedOrigins
            );
            foreach (string origin in working.PopupAllowedOrigins) allowedOrigins.Items.Add(origin);
            panel.Controls.Add(allowedOrigins);

            Label allowedStatus = BrowserDialogTheme.Description(String.Empty);
            allowedStatus.Height = 28;
            allowedStatus.AccessibleName = "Allowed popup site count";
            Action refreshAllowedStatus = delegate
            {
                int count = allowedOrigins.Items.Count;
                allowedStatus.Text = count == 0
                    ? "No popup site permissions are saved."
                    : count.ToString() + (count == 1
                        ? " exact HTTPS site permission is saved."
                        : " exact HTTPS site permissions are saved.");
            };
            refreshAllowedStatus();
            panel.Controls.Add(allowedStatus);

            FlowLayoutPanel actions = new FlowLayoutPanel();
            actions.Width = 680;
            actions.Height = 44;
            actions.WrapContents = false;
            actions.BackColor = BrowserDialogTheme.Background;
            Button removeSelected = BrowserDialogTheme.Button(
                "Remove selected",
                "Remove the selected exact HTTPS popup permission"
            );
            Button clearAll = BrowserDialogTheme.Button(
                "Clear all",
                "Remove every exact HTTPS popup permission"
            );
            Action removeSelection = delegate
            {
                int selected = allowedOrigins.SelectedIndex;
                if (selected < 0) return;
                allowedOrigins.Items.RemoveAt(selected);
                working.PopupAllowedOrigins = BrowserPopupPolicy.NormalizeAllowedOrigins(
                    allowedOrigins.Items.Cast<string>()
                );
                if (allowedOrigins.Items.Count > 0)
                    allowedOrigins.SelectedIndex = Math.Min(selected, allowedOrigins.Items.Count - 1);
                refreshAllowedStatus();
                removeSelected.Enabled = allowedOrigins.SelectedIndex >= 0;
                clearAll.Enabled = allowedOrigins.Items.Count > 0;
            };
            removeSelected.Enabled = false;
            removeSelected.Click += delegate { removeSelection(); };
            allowedOrigins.SelectedIndexChanged += delegate
            {
                removeSelected.Enabled = allowedOrigins.SelectedIndex >= 0;
            };
            allowedOrigins.KeyDown += delegate(object sender, KeyEventArgs args)
            {
                if (args.KeyCode != Keys.Delete) return;
                removeSelection();
                args.Handled = true;
                args.SuppressKeyPress = true;
            };
            clearAll.Enabled = allowedOrigins.Items.Count > 0;
            clearAll.Click += delegate
            {
                if (allowedOrigins.Items.Count == 0) return;
                DialogResult answer = MessageBox.Show(
                    "Remove every saved popup permission? Those sites will use the default popup policy after you save Settings. Reviewed login compatibility remains available in normal mode.",
                    "Clear popup permissions",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2
                );
                if (answer != DialogResult.Yes) return;
                allowedOrigins.Items.Clear();
                working.PopupAllowedOrigins = new List<string>();
                removeSelected.Enabled = false;
                clearAll.Enabled = false;
                refreshAllowedStatus();
                allowedOrigins.Focus();
            };
            actions.Controls.Add(removeSelected);
            actions.Controls.Add(clearAll);
            panel.Controls.Add(actions);

            Label boundary = BrowserDialogTheme.Description(
                "A saved site still needs a WebView2-confirmed user request. Background requests and popup bursts remain blocked. Permission never bypasses native request filtering, HTTPS or certificate checks, download confirmation, the global tab limit, or independent no-opener tab isolation."
            );
            boundary.Height = 68;
            boundary.AccessibleName = "Popup permission security boundary";
            panel.Controls.Add(boundary);
            return Page("Permissions", panel);
        }

        private TabPage BuildShieldsPage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            string health = runtime.ShieldsExtensionLoaded
                ? runtime.DnrProbePassed
                    ? "Shields extension loaded; the local DNR runtime probe passed in this session."
                    : "Shields extension loaded; the separate DNR acceptance probe has not passed in this session."
                : "Shields extension is unavailable.";
            panel.Controls.Add(BrowserDialogTheme.Description(health));
            panel.Controls.Add(BrowserDialogTheme.Description(
                "Tracking prevention requested: " + (runtime.TrackingPrevention ?? "unavailable") +
                ". Runtime update waiting for restart: " + runtime.RuntimeUpdateAvailable.ToString().ToLowerInvariant() + "."
            ));
            nativeStrictMode = BrowserDialogTheme.CheckBox(
                "Use strict native cross-site active-content policy (may break sites)",
                "Use strict native cross-site active-content policy"
            );
            nativeStrictMode.Checked = working.NativeStrictMode;
            blockYoutubeAds = BrowserDialogTheme.CheckBox(
                "Block YouTube advertising with native request and player-data protection",
                "Block YouTube advertising"
            );
            blockYoutubeAds.Checked = working.BlockYoutubeAds;
            Button controls = BrowserDialogTheme.Button("Open Shields controls", "Open ZSEC Shields extension controls");
            controls.Click += delegate
            {
                OpenShieldsRequested = true;
                DialogResult = DialogResult.OK;
                Close();
            };
            Button journalist = BrowserDialogTheme.Button(
                "Apply Journalist high-risk preset",
                "Apply the local journalist high-risk privacy preset"
            );
            journalist.Click += delegate
            {
                nativeStrictMode.Checked = true;
                blockYoutubeAds.Checked = true;
                recordHistory.Checked = false;
                clearHistoryOnExit.Checked = true;
            };
            Button compatibility = BrowserDialogTheme.Button(
                "Restore standard compatibility",
                "Disable strict third-party active-content blocking"
            );
            compatibility.Click += delegate { nativeStrictMode.Checked = false; };
            panel.Controls.Add(nativeStrictMode);
            panel.Controls.Add(blockYoutubeAds);
            panel.Controls.Add(journalist);
            panel.Controls.Add(compatibility);
            panel.Controls.Add(controls);
            panel.Controls.Add(BrowserDialogTheme.Description(
                "The Journalist preset disables new local history, clears existing history on clean exit, enables native strict third-party active-content blocking, and enables YouTube ad protection. Restore standard compatibility disables only the strict native cross-site rule. The native strict policy and the extension High-Risk mode are separate controls."
            ));
            return Page("Shields", panel);
        }

        private TabPage BuildPasswordsPage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            panel.Controls.Add(BrowserDialogTheme.Description(
                "ZSEC Passwords stores website addresses, usernames, passwords and notes in the local encrypted vault for this Windows account. Passwords are never displayed in the manager list."
            ));
            askToSavePasswords = BrowserDialogTheme.CheckBox(
                "Offer to save or update passwords after a login is submitted",
                "Offer to save or update passwords after login submission"
            );
            askToSavePasswords.AccessibleDescription =
                "Shows a confirmation containing the exact HTTPS website and username. The password is not displayed.";
            askToSavePasswords.Checked = working.PasswordSaveEnabled;
            autofillPasswords = BrowserDialogTheme.CheckBox(
                "Automatically fill a saved login on its exact HTTPS website",
                "Automatically fill saved logins only on their exact HTTPS website"
            );
            autofillPasswords.AccessibleDescription =
                "Fills a username and password on a matching top-level HTTPS page. ZSEC does not submit the form.";
            autofillPasswords.Checked = working.PasswordAutofillEnabled;
            panel.Controls.Add(askToSavePasswords);
            panel.Controls.Add(autofillPasswords);
            Button open = BrowserDialogTheme.Button(
                "Save settings and open ZSEC Passwords",
                "Save these settings and open the encrypted password vault"
            );
            open.Click += delegate
            {
                SaveSettings(open, EventArgs.Empty);
                if (DialogResult == DialogResult.OK) OpenPasswordsRequested = true;
            };
            panel.Controls.Add(open);
            int excludedCount = working.PasswordNeverSaveOrigins == null
                ? 0
                : working.PasswordNeverSaveOrigins.Count;
            Label exclusions = BrowserDialogTheme.Description(
                excludedCount == 0
                    ? "Never-save list: no websites excluded."
                    : "Never-save list: " + excludedCount.ToString() +
                        (excludedCount == 1 ? " website excluded." : " websites excluded.")
            );
            exclusions.AccessibleName = "Password never-save list status";
            Button clearExclusions = BrowserDialogTheme.Button(
                "Clear never-save list",
                "Allow password save prompts again for all excluded websites"
            );
            clearExclusions.Enabled = excludedCount > 0;
            clearExclusions.Click += delegate
            {
                DialogResult answer = MessageBox.Show(
                    "Allow password save prompts again for every website on the never-save list? This change takes effect only after you save Settings.",
                    "Clear never-save list",
                    MessageBoxButtons.YesNo,
                    MessageBoxIcon.Question,
                    MessageBoxDefaultButton.Button2
                );
                if (answer != DialogResult.Yes) return;
                working.PasswordNeverSaveOrigins.Clear();
                exclusions.Text = "Never-save list: no websites excluded. Save Settings to apply.";
                clearExclusions.Enabled = false;
            };
            panel.Controls.Add(exclusions);
            panel.Controls.Add(clearExclusions);
            Label credentialBoundary = BrowserDialogTheme.Description(
                "Both options start off and require your opt-in. Passwords are never saved without confirmation, and ZSEC never submits login forms. Save and fill are limited to the current top-level exact HTTPS origin; HTTP pages, frames, internal pages and other origins are excluded."
            );
            credentialBoundary.Height = 64;
            credentialBoundary.AccessibleName = "Password save and fill security boundary";
            panel.Controls.Add(credentialBoundary);
            return Page("Passwords", panel);
        }

        private TabPage BuildStartupPage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            panel.Controls.Add(BrowserDialogTheme.Description(
                "When you continue where you left off, ZSEC restores the tab addresses and the selected tab. Disabling history, clearing history on exit or using High-Risk mode turns off session saving."
            ));
            startupMode = new ComboBox();
            startupMode.DropDownStyle = ComboBoxStyle.DropDownList;
            startupMode.Width = 360;
            startupMode.AccessibleName = "Startup page choice";
            startupMode.Items.AddRange(new object[] { "ZSEC home", "Private local new tab", "Custom HTTPS page", "Continue where you left off" });
            startupMode.SelectedIndex = working.StartupMode == "new_tab" ? 1 : working.StartupMode == "custom" ? 2 : working.StartupMode == "restore" ? 3 : 0;
            customStartup = new TextBox();
            customStartup.Width = 620;
            customStartup.Text = working.CustomStartupUrl;
            customStartup.AccessibleName = "Custom HTTPS startup address";
            startupMode.SelectedIndexChanged += delegate
            {
                customStartup.Enabled = startupMode.SelectedIndex == 2;
            };
            customStartup.Enabled = startupMode.SelectedIndex == 2;
            panel.Controls.Add(startupMode);
            panel.Controls.Add(customStartup);
            return Page("Startup", panel);
        }

        private TabPage BuildAppearancePage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            panel.Controls.Add(BrowserDialogTheme.Description(
                "Choose a contrast-tested native browser theme and accent. The palette applies to browser chrome, tabs, local new-tab surfaces and ZSEC dialogs after ZSEC Browser restarts. Web pages keep their own colours."
            ));
            themeChoice = new ComboBox();
            themeChoice.DropDownStyle = ComboBoxStyle.DropDownList;
            themeChoice.Width = 360;
            themeChoice.AccessibleName = "Browser colour theme";
            foreach (string key in BrowserThemePalette.ThemeKeys)
            {
                themeChoice.Items.Add(BrowserThemePalette.ThemeDisplayName(key));
            }
            themeChoice.SelectedIndex = Array.IndexOf(
                BrowserThemePalette.ThemeKeys,
                BrowserThemePalette.NormalizeTheme(working.Theme)
            );
            accentChoice = new ComboBox();
            accentChoice.DropDownStyle = ComboBoxStyle.DropDownList;
            accentChoice.Width = 360;
            accentChoice.AccessibleName = "Browser accent colour";
            foreach (string key in BrowserThemePalette.AccentKeys)
            {
                accentChoice.Items.Add(BrowserThemePalette.AccentDisplayName(key));
            }
            accentChoice.SelectedIndex = Array.IndexOf(
                BrowserThemePalette.AccentKeys,
                BrowserThemePalette.NormalizeAccent(working.AccentColor)
            );
            panel.Controls.Add(themeChoice);
            panel.Controls.Add(accentChoice);
            showBookmarksBar = BrowserDialogTheme.CheckBox(
                "Show bookmarks bar",
                "Show bookmarks bar"
            );
            showBookmarksBar.Checked = working.ShowBookmarksBar;
            minimizeToTray = BrowserDialogTheme.CheckBox(
                "Minimize the window to the notification area",
                "Minimize ZSEC Browser to the notification area"
            );
            minimizeToTray.Checked = working.MinimizeToTray;
            panel.Controls.Add(showBookmarksBar);
            panel.Controls.Add(minimizeToTray);
            panel.Controls.Add(BrowserDialogTheme.Description(
                "All supplied palettes avoid white startup surfaces and meet the ZSEC dark-shell contrast floor. System font scaling remains enabled."
            ));
            return Page("Appearance", panel);
        }

        private TabPage BuildDownloadsPage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            panel.Controls.Add(BrowserDialogTheme.Description(
                "Every download still requires an explicit allow decision. ZSEC never opens downloaded files automatically."
            ));
            askDownloadLocation = BrowserDialogTheme.CheckBox(
                "Ask where to save each approved download",
                "Ask where to save each approved download"
            );
            askDownloadLocation.Checked = working.AskDownloadLocation;
            downloadDirectory = new TextBox();
            downloadDirectory.Width = 620;
            downloadDirectory.Text = working.DownloadDirectory;
            downloadDirectory.ReadOnly = true;
            downloadDirectory.AccessibleName = "Default download directory";
            Button browse = BrowserDialogTheme.Button("Choose folder", "Choose default download folder");
            browse.Click += delegate
            {
                FolderBrowserDialog picker = new FolderBrowserDialog();
                picker.Description = "Choose the default ZSEC Browser download folder";
                picker.SelectedPath = Directory.Exists(downloadDirectory.Text)
                    ? downloadDirectory.Text
                    : Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
                if (picker.ShowDialog(this) == DialogResult.OK)
                {
                    downloadDirectory.Text = picker.SelectedPath;
                }
            };
            panel.Controls.Add(askDownloadLocation);
            panel.Controls.Add(downloadDirectory);
            panel.Controls.Add(browse);
            return Page("Downloads", panel);
        }

        private TabPage BuildDefaultBehaviorPage()
        {
            FlowLayoutPanel panel = BrowserDialogTheme.PagePanel();
            closeToTray = BrowserDialogTheme.CheckBox(
                "Close button hides the browser in the notification area",
                "Close button minimizes ZSEC Browser to the notification area"
            );
            closeToTray.Checked = working.CloseToTray;
            panel.Controls.Add(closeToTray);
            panel.Controls.Add(BrowserDialogTheme.Description(
                "ZSEC Browser is registered as an available HTTP, HTTPS, HTM and HTML handler. Windows protects the actual default-app choice; use Set as default browser from the main menu and confirm the associations in Windows Settings."
            ));
            panel.Controls.Add(BrowserDialogTheme.Description(
                "HTTPS upgrades, certificate-error blocking, separate profile storage, disabled WebView2 password storage and disabled host objects remain enforced. Optional ZSEC local-vault save and fill are controlled on the Passwords page."
            ));
            return Page("Default behavior", panel);
        }

        private static TabPage Page(string title, Control content)
        {
            TabPage page = new TabPage(title);
            page.BackColor = BrowserDialogTheme.Background;
            page.ForeColor = BrowserDialogTheme.Foreground;
            page.Controls.Add(content);
            return page;
        }

        private void SaveSettings(object sender, EventArgs args)
        {
            if (startupMode.SelectedIndex == 2)
            {
                Uri parsed;
                if (!BrowserDataStore.TryNormalizeWebUrl(customStartup.Text, out parsed) ||
                    parsed.Scheme != Uri.UriSchemeHttps)
                {
                    MessageBox.Show(
                        "The custom startup page must be a complete HTTPS address.",
                        "ZSEC Browser",
                        MessageBoxButtons.OK,
                        MessageBoxIcon.Warning
                    );
                    customStartup.Focus();
                    return;
                }
                working.CustomStartupUrl = parsed.AbsoluteUri;
            }
            working.StartupMode = startupMode.SelectedIndex == 1
                ? "new_tab"
                : startupMode.SelectedIndex == 2 ? "custom" : startupMode.SelectedIndex == 3 ? "restore" : "home";
            working.RecordHistory = recordHistory.Checked;
            working.ClearHistoryOnExit = clearHistoryOnExit.Checked;
            working.ShowBookmarksBar = showBookmarksBar.Checked;
            working.MinimizeToTray = minimizeToTray.Checked;
            working.CloseToTray = closeToTray.Checked;
            working.AskDownloadLocation = askDownloadLocation.Checked;
            working.DownloadDirectory = downloadDirectory.Text;
            working.NativeStrictMode = nativeStrictMode.Checked;
            working.BlockYoutubeAds = blockYoutubeAds.Checked;
            BrowserSearchProvider selectedProvider = searchEngine.SelectedItem as BrowserSearchProvider;
            working.SearchEngine = selectedProvider == null ? "brave" : selectedProvider.Key;
            working.PasswordSaveEnabled = askToSavePasswords.Checked;
            working.PasswordAutofillEnabled = autofillPasswords.Checked;
            working.Theme = BrowserThemePalette.ThemeKeys[Math.Max(0, themeChoice.SelectedIndex)];
            working.AccentColor = BrowserThemePalette.AccentKeys[Math.Max(0, accentChoice.SelectedIndex)];
            DialogResult = DialogResult.OK;
            Close();
        }
    }
}
