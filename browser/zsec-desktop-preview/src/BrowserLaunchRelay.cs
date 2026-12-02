using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.IO.Pipes;
using System.Linq;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Web.Script.Serialization;

namespace TalkToAI.ZsecBrowserPreview
{
    // Coordinates launches of the same profile in the same Windows session.
    // The relay can only activate a window or pass a bounded list of web addresses.
    internal sealed class BrowserLaunchRelay : IDisposable
    {
        private const int MaximumPayloadBytes = 64 * 1024;
        private readonly string name;
        private readonly Mutex mutex;
        private readonly SecurityIdentifier user;
        private readonly CancellationTokenSource shutdown = new CancellationTokenSource();
        private NamedPipeServerStream server;
        private Task listener;

        internal bool IsPrimary { get; private set; }

        internal BrowserLaunchRelay(string productRoot)
        {
            using (var identity = WindowsIdentity.GetCurrent()) user = identity.User;
            string fullRoot = Path.GetFullPath(productRoot).TrimEnd(Path.DirectorySeparatorChar).ToUpperInvariant();
            using (var sha = SHA256.Create())
            {
                string key = user.Value + "|" + Process.GetCurrentProcess().SessionId + "|" + fullRoot;
                name = "TalkToAI.ZsecBrowser." + BitConverter.ToString(sha.ComputeHash(Encoding.UTF8.GetBytes(key))).Replace("-", "");
            }
            var security = new MutexSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new MutexAccessRule(user, MutexRights.FullControl, AccessControlType.Allow));
            bool created;
            mutex = new Mutex(false, @"Local\" + name, out created, security);
            try { IsPrimary = mutex.WaitOne(0); }
            catch (AbandonedMutexException) { IsPrimary = true; }
        }

        internal void Start(Func<string[], bool> enqueue)
        {
            var security = new PipeSecurity();
            security.SetAccessRuleProtection(true, false);
            security.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            security.AddAccessRule(new PipeAccessRule(user, PipeAccessRights.ReadWrite, AccessControlType.Allow));
            server = new NamedPipeServerStream(name, PipeDirection.InOut, 1, PipeTransmissionMode.Byte,
                PipeOptions.Asynchronous, 4096, 4096, security);
            listener = ListenAsync(enqueue, shutdown.Token);
        }

        internal bool Forward(IList<string> urls)
        {
            byte[] payload = Encoding.UTF8.GetBytes(Serializer().Serialize(urls));
            if (payload.Length > MaximumPayloadBytes) return false;
            using (var client = new NamedPipeClientStream(".", name, PipeDirection.InOut,
                PipeOptions.Asynchronous, TokenImpersonationLevel.Identification))
            using (var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(4)))
            {
                try
                {
                    client.Connect(2500);
                    return SendAsync(client, payload, timeout.Token).GetAwaiter().GetResult();
                }
                catch (IOException) { return false; }
                catch (TimeoutException) { return false; }
                catch (OperationCanceledException) { return false; }
            }
        }

        private static async Task<bool> SendAsync(Stream pipe, byte[] payload, CancellationToken token)
        {
            byte[] length = BitConverter.GetBytes(payload.Length);
            await pipe.WriteAsync(length, 0, length.Length, token).ConfigureAwait(false);
            await pipe.WriteAsync(payload, 0, payload.Length, token).ConfigureAwait(false);
            var result = new byte[1];
            return await pipe.ReadAsync(result, 0, result.Length, token).ConfigureAwait(false) == 1 && result[0] == 1;
        }

        private async Task ListenAsync(Func<string[], bool> enqueue, CancellationToken stopping)
        {
            while (!stopping.IsCancellationRequested)
            {
                bool connected = false;
                try
                {
                    await server.WaitForConnectionAsync(stopping).ConfigureAwait(false);
                    connected = true;
                    using (var timeout = CancellationTokenSource.CreateLinkedTokenSource(stopping))
                    {
                        timeout.CancelAfter(2000);
                        string[] urls = await ReceiveAsync(server, timeout.Token).ConfigureAwait(false);
                        var result = new byte[] { urls != null && enqueue(urls) ? (byte)1 : (byte)0 };
                        await server.WriteAsync(result, 0, result.Length, timeout.Token).ConfigureAwait(false);
                        // A pipe disconnect discards unread bytes. Let the launcher read the reply
                        // and close first, with the same short deadline for an abandoned client.
                        await server.ReadAsync(result, 0, result.Length, timeout.Token).ConfigureAwait(false);
                    }
                }
                catch (IOException) { }
                catch (OperationCanceledException) { }
                catch (ObjectDisposedException) { return; }
                finally
                {
                    // Keep one server handle for the life of the primary. A short or
                    // disconnected client must never take down the next launch.
                    if (!stopping.IsCancellationRequested && connected)
                    {
                        try { server.Disconnect(); }
                        catch (InvalidOperationException) { }
                        catch (IOException) { }
                    }
                }
            }
        }

        private static async Task<string[]> ReceiveAsync(Stream pipe, CancellationToken token)
        {
            var size = new byte[4];
            if (!await ReadFullyAsync(pipe, size, token).ConfigureAwait(false)) return null;
            int length = BitConverter.ToInt32(size, 0);
            if (length <= 0 || length > MaximumPayloadBytes) return null;
            var payload = new byte[length];
            if (!await ReadFullyAsync(pipe, payload, token).ConfigureAwait(false)) return null;
            try
            {
                var urls = Serializer().Deserialize<string[]>(new UTF8Encoding(false, true).GetString(payload));
                if (urls == null || urls.Length > BrowserSession.MaximumTabs) return null;
                var cleaned = new List<string>();
                foreach (string url in urls)
                {
                    Uri parsed;
                    if (!BrowserDataStore.TryNormalizeWebUrl(url, out parsed) ||
                        !String.IsNullOrEmpty(parsed.UserInfo)) return null;
                    cleaned.Add(parsed.AbsoluteUri);
                }
                return cleaned.Distinct(StringComparer.Ordinal).ToArray();
            }
            catch (ArgumentException) { return null; }
            catch (InvalidOperationException) { return null; }
        }

        private static async Task<bool> ReadFullyAsync(Stream pipe, byte[] buffer, CancellationToken token)
        {
            int offset = 0;
            while (offset < buffer.Length)
            {
                int read = await pipe.ReadAsync(buffer, offset, buffer.Length - offset, token).ConfigureAwait(false);
                if (read == 0) return false;
                offset += read;
            }
            return true;
        }

        private static JavaScriptSerializer Serializer()
        {
            return new JavaScriptSerializer { MaxJsonLength = MaximumPayloadBytes, RecursionLimit = 3 };
        }

        public void Dispose()
        {
            shutdown.Cancel();
            try
            {
                if (server != null) server.Dispose();
                if (listener != null) listener.Wait(TimeSpan.FromSeconds(1));
            }
            finally
            {
                if (IsPrimary) mutex.ReleaseMutex();
                mutex.Dispose();
                shutdown.Dispose();
            }
        }
    }
}
