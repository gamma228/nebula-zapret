using System.Runtime.InteropServices;

namespace Nebula.Core.PacketEngine;

/// <summary>
/// Точный ABI-структурный маппинг WINDIVERT_ADDRESS (WinDivert 2.2 x64, ровно 80 байт).
/// </summary>
[StructLayout(LayoutKind.Explicit, Size = 80)]
public unsafe struct WinDivertAddress
{
    [FieldOffset(0)]
    public long Timestamp;

    // Bitfield layout (WinDivert 2.2):
    // bits 0..7   : Layer (8)
    // bits 8..15  : Event (8)
    // bit 16      : Sniffed (1)
    // bit 17      : Outbound (1)
    // bit 18      : Loopback (1)
    // bit 19      : Impostor (1)
    // bit 20      : IPv6 (1)
    // bit 21      : IPChecksum (1)
    // bit 22      : TCPChecksum (1)
    // bit 23      : UDPChecksum (1)
    [FieldOffset(8)]
    public uint Flags;

    [FieldOffset(12)]
    public uint Reserved2;

    // WINDIVERT_DATA_NETWORK (union at offset 16, padded to 64 bytes -> total struct size 80)
    [FieldOffset(16)]
    public uint IfIdx;

    [FieldOffset(20)]
    public uint SubIfIdx;

    [FieldOffset(16)]
    private fixed byte _unionPad[64];

    public readonly byte Layer => (byte)(Flags & 0xFF);
    public readonly byte Event => (byte)((Flags >> 8) & 0xFF);
    public readonly bool Sniffed => (Flags & (1u << 16)) != 0;
    public bool Outbound
    {
        readonly get => (Flags & (1u << 17)) != 0;
        set => Flags = value ? (Flags | (1u << 17)) : (Flags & ~(1u << 17));
    }
    public readonly bool Loopback => (Flags & (1u << 18)) != 0;
    public bool Impostor
    {
        readonly get => (Flags & (1u << 19)) != 0;
        set => Flags = value ? (Flags | (1u << 19)) : (Flags & ~(1u << 19));
    }
    public bool IPv6
    {
        readonly get => (Flags & (1u << 20)) != 0;
        set => Flags = value ? (Flags | (1u << 20)) : (Flags & ~(1u << 20));
    }
    public bool IpChecksum
    {
        readonly get => (Flags & (1u << 21)) != 0;
        set => Flags = value ? (Flags | (1u << 21)) : (Flags & ~(1u << 21));
    }
    public bool TcpChecksum
    {
        readonly get => (Flags & (1u << 22)) != 0;
        set => Flags = value ? (Flags | (1u << 22)) : (Flags & ~(1u << 22));
    }
    public bool UdpChecksum
    {
        readonly get => (Flags & (1u << 23)) != 0;
        set => Flags = value ? (Flags | (1u << 23)) : (Flags & ~(1u << 23));
    }
}

public enum WinDivertLayer : int
{
    Network = 0,
    NetworkForward = 1,
    Flow = 2,
    Socket = 3,
    Reflect = 4
}

public enum WinDivertParam : int
{
    QueueLength = 0,
    QueueTime = 1,
    QueueSize = 2,
    VersionMajor = 3,
    VersionMinor = 4
}

public enum WinDivertShutdown : int
{
    Recv = 0x1,
    Send = 0x2,
    Both = 0x3
}

/// <summary>
/// Нативный P/Invoke-мост к официальному подписанному драйверу WinDivert 2.2 (WinDivert.dll / WinDivert64.sys).
/// Загружает DLL напрямую из engine\bin без Cygwin и без сторонних процессов.
/// </summary>
public static unsafe class WinDivertNative
{
    public const ulong CalcChecksumsNoIp = 0x0001;
    public const ulong CalcChecksumsNoIcmp = 0x0002;
    public const ulong CalcChecksumsNoIcmpV6 = 0x0004;
    public const ulong CalcChecksumsNoTcp = 0x0008;
    public const ulong CalcChecksumsNoUdp = 0x0010;

    private static readonly object LoadLock = new();
    private static IntPtr _moduleHandle = IntPtr.Zero;

    private static delegate* unmanaged[Stdcall]<byte*, int, short, ulong, IntPtr> _open;
    private static delegate* unmanaged[Stdcall]<IntPtr, byte*, uint, uint*, WinDivertAddress*, int> _recv;
    private static delegate* unmanaged[Stdcall]<IntPtr, byte*, uint, uint*, WinDivertAddress*, int> _send;
    private static delegate* unmanaged[Stdcall]<IntPtr, int, ulong, int> _setParam;
    private static delegate* unmanaged[Stdcall]<IntPtr, int, int> _shutdown;
    private static delegate* unmanaged[Stdcall]<IntPtr, int> _close;
    private static delegate* unmanaged[Stdcall]<byte*, uint, WinDivertAddress*, ulong, int> _calcChecksums;
    private static delegate* unmanaged[Stdcall]<byte*, int, byte*, uint, byte**, uint*, int> _compileFilter;

    public static bool IsLoaded => _moduleHandle != IntPtr.Zero;

    /// <summary>Загружает WinDivert.dll по явному пути (рядом с WinDivert64.sys).</summary>
    public static void EnsureLoaded(string dllPath)
    {
        if (_moduleHandle != IntPtr.Zero)
            return;

        lock (LoadLock)
        {
            if (_moduleHandle != IntPtr.Zero)
                return;

            if (!File.Exists(dllPath))
                throw new FileNotFoundException($"Не найден драйверный модуль WinDivert.dll: {dllPath}", dllPath);

            var handle = NativeLibrary.Load(dllPath);
            _open = (delegate* unmanaged[Stdcall]<byte*, int, short, ulong, IntPtr>)NativeLibrary.GetExport(handle, "WinDivertOpen");
            _recv = (delegate* unmanaged[Stdcall]<IntPtr, byte*, uint, uint*, WinDivertAddress*, int>)NativeLibrary.GetExport(handle, "WinDivertRecv");
            _send = (delegate* unmanaged[Stdcall]<IntPtr, byte*, uint, uint*, WinDivertAddress*, int>)NativeLibrary.GetExport(handle, "WinDivertSend");
            _setParam = (delegate* unmanaged[Stdcall]<IntPtr, int, ulong, int>)NativeLibrary.GetExport(handle, "WinDivertSetParam");
            _shutdown = (delegate* unmanaged[Stdcall]<IntPtr, int, int>)NativeLibrary.GetExport(handle, "WinDivertShutdown");
            _close = (delegate* unmanaged[Stdcall]<IntPtr, int>)NativeLibrary.GetExport(handle, "WinDivertClose");
            _calcChecksums = (delegate* unmanaged[Stdcall]<byte*, uint, WinDivertAddress*, ulong, int>)NativeLibrary.GetExport(handle, "WinDivertHelperCalcChecksums");
            _compileFilter = (delegate* unmanaged[Stdcall]<byte*, int, byte*, uint, byte**, uint*, int>)NativeLibrary.GetExport(handle, "WinDivertHelperCompileFilter");
            _moduleHandle = handle;
        }
    }

    public static IntPtr Open(string filter, WinDivertLayer layer = WinDivertLayer.Network, short priority = 0, ulong flags = 0)
    {
        var filterBytes = System.Text.Encoding.ASCII.GetBytes(filter + "\0");
        fixed (byte* pFilter = filterBytes)
        {
            return _open(pFilter, (int)layer, priority, flags);
        }
    }

    public static bool Recv(IntPtr handle, Span<byte> buffer, out uint readLen, out WinDivertAddress addr)
    {
        uint len = 0;
        WinDivertAddress localAddr = default;
        fixed (byte* pBuf = buffer)
        {
            int ok = _recv(handle, pBuf, (uint)buffer.Length, &len, &localAddr);
            readLen = len;
            addr = localAddr;
            return ok != 0;
        }
    }

    public static bool Send(IntPtr handle, ReadOnlySpan<byte> packet, ref WinDivertAddress addr, out uint sendLen)
    {
        uint len = 0;
        fixed (byte* pBuf = packet)
        fixed (WinDivertAddress* pAddr = &addr)
        {
            int ok = _send(handle, pBuf, (uint)packet.Length, &len, pAddr);
            sendLen = len;
            return ok != 0;
        }
    }

    public static bool SetParam(IntPtr handle, WinDivertParam param, ulong value) =>
        _setParam(handle, (int)param, value) != 0;

    public static bool Shutdown(IntPtr handle, WinDivertShutdown how) =>
        _shutdown(handle, (int)how) != 0;

    public static bool Close(IntPtr handle) =>
        _close(handle) != 0;

    public static bool CalcChecksums(Span<byte> packet, ref WinDivertAddress addr, ulong flags = 0)
    {
        fixed (byte* pBuf = packet)
        fixed (WinDivertAddress* pAddr = &addr)
        {
            return _calcChecksums(pBuf, (uint)packet.Length, pAddr, flags) != 0;
        }
    }

    /// <summary>Проверяет корректность фильтра WinDivert 2.2 напрямую через WinDivertHelperCompileFilter (без прав администратора).</summary>
    public static bool TryCompileFilter(string filter, out string? error, WinDivertLayer layer = WinDivertLayer.Network)
    {
        error = null;
        var bytes = System.Text.Encoding.ASCII.GetBytes(filter + "\0");
        var obj = new byte[8192];
        byte* errPtr = null;
        uint errPos = 0;

        fixed (byte* pFilter = bytes)
        fixed (byte* pObj = obj)
        {
            int ok = _compileFilter(pFilter, (int)layer, pObj, (uint)obj.Length, &errPtr, &errPos);
            if (ok != 0)
                return true;

            var msg = errPtr != null ? Marshal.PtrToStringAnsi((IntPtr)errPtr) : "syntax error";
            error = $"pos {errPos}: {msg}";
            return false;
        }
    }
}
