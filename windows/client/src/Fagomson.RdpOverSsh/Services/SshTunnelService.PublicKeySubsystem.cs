using System.Collections.Concurrent;
using System.IO;
using System.Reflection;
using System.Text;
using Renci.SshNet;

namespace Fagomson.RdpOverSsh.Services;

public sealed partial class SshTunnelService
{
    // SSH.NET 2026.0 exposes arbitrary subsystem requests on its internal session channel.
    // Keep this version-specific adapter here. Shell and SFTP use the normal public APIs.
    internal Task<bool> UsePublicKeySubsystemAsync(string? publicKey, CancellationToken token)
    {
        var client = _client ?? throw new InvalidOperationException("SSH disconnected.");
        return Task.Run(() =>
        {
            using var deadline = CancellationTokenSource.CreateLinkedTokenSource(token);
            deadline.CancelAfter(TimeSpan.FromSeconds(12));
            var assembly = typeof(SshClient).Assembly;
            var session = typeof(BaseClient).GetProperty("Session", BindingFlags.Instance | BindingFlags.NonPublic)!.GetValue(client);
            var channel = assembly.GetType("Renci.SshNet.ISession", true)!.GetMethod("CreateChannelSession")!.Invoke(session, null)!;
            using var lifetime = (IDisposable)channel;
            var sessionType = assembly.GetType("Renci.SshNet.Channels.IChannelSession", true)!;
            var channelType = assembly.GetType("Renci.SshNet.Channels.IChannel", true)!;
            using var input = new SubsystemInput(deadline.Token);
            void Subscribe(string name, string method)
            {
                var ev = channelType.GetEvent(name)!;
                ev.AddEventHandler(channel, Delegate.CreateDelegate(ev.EventHandlerType!, input, typeof(SubsystemInput).GetMethod(method)!));
            }
            Subscribe("DataReceived", nameof(SubsystemInput.Receive));
            Subscribe("Closed", nameof(SubsystemInput.End));
            Subscribe("Exception", nameof(SubsystemInput.End));
            using var stop = deadline.Token.Register(() => Task.Run(() => { try { lifetime.Dispose(); } catch (ObjectDisposedException) { } }));
            deadline.Token.ThrowIfCancellationRequested();
            sessionType.GetMethod("Open")!.Invoke(channel, null);
            if (!(bool)sessionType.GetMethod("SendSubsystemRequest")!.Invoke(channel, new object[] { "publickey" })!) return false;
            void Send(byte[] payload)
            {
                var wire = LengthPrefix(payload);
                channelType.GetMethod("SendData", new[] { typeof(byte[]) })!.Invoke(channel, new object[] { wire });
            }
            Send(LengthPrefix(Encoding.ASCII.GetBytes("version")).Concat(new byte[] { 0, 0, 0, 2 }).ToArray());
            byte[] version;
            try { version = input.Packet(); }
            catch (EndOfStreamException) when (client.IsConnected && !token.IsCancellationRequested) { return false; }
            if (version.Length != 15 || ReadWord(version, 0) != 7 || Encoding.ASCII.GetString(version, 4, 7) != "version" ||
                ReadWord(version, 11) < 2) return false;
            if (publicKey == null) return true;

            var parts = publicKey.Split(new[] { ' ' }, StringSplitOptions.RemoveEmptyEntries);
            var blob = Convert.FromBase64String(parts[1]);
            using var add = new MemoryStream();
            void Field(byte[] bytes) { var field = LengthPrefix(bytes); add.Write(field, 0, field.Length); }
            Field(Encoding.ASCII.GetBytes("add"));
            Field(Encoding.ASCII.GetBytes(parts[0]));
            Field(blob);
            add.Write(new byte[5], 0, 5); // overwrite=false, zero optional attributes
            deadline.Token.ThrowIfCancellationRequested();
            if (!ReferenceEquals(_client, client) || !client.IsConnected) throw new IOException("SSH connection changed.");
            Send(add.ToArray());
            var reply = input.Packet();
            if (reply.Length < 22 || ReadWord(reply, 0) != 6 || Encoding.ASCII.GetString(reply, 4, 6) != "status")
                throw new InvalidDataException("Invalid SSH publickey status.");
            var status = ReadWord(reply, 10);
            var descriptionSize = ReadWord(reply, 14);
            if (descriptionSize < 0 || descriptionSize > reply.Length - 22 ||
                ReadWord(reply, 18 + descriptionSize) != reply.Length - 22 - descriptionSize)
                throw new InvalidDataException("Invalid SSH publickey status fields.");
            if (status != 0 && status != 6)
                throw new InvalidOperationException(ServerMaintenanceService.Text("Сервер отклонил добавление ключа. Код RFC 4819 ", "Server rejected public key registration. RFC 4819 status ") + status);
            return true;
        }, token);
    }

    private static int ReadWord(byte[] bytes, int at) => (bytes[at] << 24) | (bytes[at + 1] << 16) | (bytes[at + 2] << 8) | bytes[at + 3];

    private static byte[] LengthPrefix(byte[] bytes) =>
        new[] { (byte)(bytes.Length >> 24), (byte)(bytes.Length >> 16), (byte)(bytes.Length >> 8), (byte)bytes.Length }.Concat(bytes).ToArray();

    private sealed class SubsystemInput : IDisposable
    {
        private readonly BlockingCollection<byte[]> _chunks = new(32);
        private readonly CancellationToken _token;
        private byte[] _chunk = Array.Empty<byte>();
        private int _offset;
        internal SubsystemInput(CancellationToken token) => _token = token;

        public void Receive(object sender, EventArgs args)
        {
            var data = (ArraySegment<byte>)args.GetType().GetProperty("Data")!.GetValue(args)!;
            try
            {
                if (data.Count > 65536 || !_chunks.TryAdd(data.ToArray())) _chunks.CompleteAdding();
            }
            catch (InvalidOperationException) { }
        }

        public void End(object sender, EventArgs args) => _chunks.CompleteAdding();
        public void Dispose() => _chunks.CompleteAdding();

        private byte[] Read(int size)
        {
            var result = new byte[size];
            for (int i = 0; i < size;)
            {
                if (_offset == _chunk.Length)
                {
                    if (!_chunks.TryTake(out _chunk, Timeout.Infinite, _token)) throw new EndOfStreamException();
                    _offset = 0;
                }
                int n = Math.Min(size - i, _chunk.Length - _offset);
                Buffer.BlockCopy(_chunk, _offset, result, i, n);
                i += n;
                _offset += n;
            }
            return result;
        }

        internal byte[] Packet()
        {
            int size = ReadWord(Read(4), 0);
            if (size < 4 || size > 65536) throw new InvalidDataException("Invalid SSH publickey packet length.");
            return Read(size);
        }
    }
}
