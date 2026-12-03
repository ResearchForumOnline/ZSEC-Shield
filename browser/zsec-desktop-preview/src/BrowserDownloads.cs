using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using Microsoft.Web.WebView2.Core;
using Microsoft.Web.WebView2.WinForms;

namespace TalkToAI.ZsecBrowserPreview
{
    // WebView2 owns the download and its history. Keep references to unfinished
    // transfers for the toolbar count, collision checks and the exit prompt.
    internal sealed class BrowserDownloads : IDisposable
    {
        private sealed class Transfer
        {
            internal CoreWebView2DownloadOperation Operation;
            internal WebView2 View;
            internal string Path;
            internal bool Private;
            internal EventHandler<object> StateChanged;
        }

        private readonly List<Transfer> unfinished = new List<Transfer>();
        internal event Action Changed;
        internal int Count { get { return unfinished.Count; } }

        internal int CountFor(bool privateMode)
        {
            return unfinished.Count(item => item.Private == privateMode);
        }

        internal bool HasTransfersIn(WebView2 view)
        {
            return unfinished.Any(item => item.View == view);
        }

        internal bool IsReserved(string path)
        {
            return unfinished.Any(item => String.Equals(item.Path, path, StringComparison.OrdinalIgnoreCase));
        }

        internal void Track(CoreWebView2DownloadOperation operation, WebView2 view, string path, bool privateMode)
        {
            var transfer = new Transfer { Operation = operation, View = view, Path = path, Private = privateMode };
            transfer.StateChanged = delegate { Update(transfer); };
            operation.StateChanged += transfer.StateChanged;
            unfinished.Add(transfer);
            Changed?.Invoke();
        }

        internal void CancelPrivateTransfers()
        {
            foreach (Transfer transfer in unfinished.Where(item => item.Private).ToArray())
            {
                try { transfer.Operation.Cancel(); }
                catch (COMException) { }
                catch (InvalidOperationException) { }
                if (unfinished.Contains(transfer)) Remove(transfer);
            }
            Changed?.Invoke();
        }

        private void Update(Transfer transfer)
        {
            try
            {
                if (transfer.Operation.State == CoreWebView2DownloadState.InProgress ||
                    (transfer.Operation.State == CoreWebView2DownloadState.Interrupted && transfer.Operation.CanResume))
                    return;
            }
            catch (COMException) { }
            catch (InvalidOperationException) { }

            Remove(transfer);
            Changed?.Invoke();
        }

        private void Remove(Transfer transfer)
        {
            unfinished.Remove(transfer);
            try { transfer.Operation.StateChanged -= transfer.StateChanged; }
            catch (COMException) { }
            catch (InvalidOperationException) { }
        }

        public void Dispose()
        {
            foreach (Transfer transfer in unfinished.ToArray()) Remove(transfer);
        }
    }
}
