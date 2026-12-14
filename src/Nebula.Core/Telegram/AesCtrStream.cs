using System.Security.Cryptography;

namespace Nebula.Core.Telegram;

/// <summary>
/// Потоковый шифр AES-256-CTR (big-endian 128-bit counter) поверх системного Aes ECB (AES-NI).
/// Совместим с MTProto obfuscated2 и не требует внешних NuGet-пакетов.
/// </summary>
public sealed class AesCtrStream : IDisposable
{
    private readonly Aes _aes;
    private readonly ICryptoTransform _ecb;
    private readonly byte[] _counter = new byte[16];
    private readonly byte[] _keystream = new byte[16];
    private int _keystreamOffset = 16;
    private bool _disposed;

    public AesCtrStream(ReadOnlySpan<byte> key, ReadOnlySpan<byte> iv)
    {
        if (key.Length is not (16 or 24 or 32))
            throw new ArgumentException("AES key must be 16, 24, or 32 bytes.", nameof(key));
        if (iv.Length != 16)
            throw new ArgumentException("AES-CTR IV must be 16 bytes.", nameof(iv));

        _aes = Aes.Create();
        _aes.Mode = CipherMode.ECB;
        _aes.Padding = PaddingMode.None;
        _aes.Key = key.ToArray();
        _ecb = _aes.CreateEncryptor();
        iv.CopyTo(_counter);
    }

    /// <summary>Шифрует/дешифрует данные (AES-CTR симметричен) и возвращает новый буфер.</summary>
    public byte[] Transform(ReadOnlySpan<byte> input)
    {
        if (input.IsEmpty)
            return [];

        var output = new byte[input.Length];
        Transform(input, output);
        return output;
    }

    /// <summary>Шифрует/дешифрует данные из input в output (допускается in-place).</summary>
    public void Transform(ReadOnlySpan<byte> input, Span<byte> output)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (output.Length < input.Length)
            throw new ArgumentException("Output buffer is smaller than input.", nameof(output));

        int i = 0;
        int len = input.Length;
        while (i < len)
        {
            if (_keystreamOffset == 16)
            {
                _ecb.TransformBlock(_counter, 0, 16, _keystream, 0);
                IncrementCounterBigEndian(_counter);
                _keystreamOffset = 0;
            }

            int take = Math.Min(16 - _keystreamOffset, len - i);
            for (int j = 0; j < take; j++)
                output[i + j] = (byte)(input[i + j] ^ _keystream[_keystreamOffset + j]);

            _keystreamOffset += take;
            i += take;
        }
    }

    /// <summary>Прокручивает поток ключей вперёд на указанное число байт (например, 64 байта init).</summary>
    public void Skip(int byteCount)
    {
        ObjectDisposedException.ThrowIf(_disposed, this);
        if (byteCount <= 0)
            return;

        Span<byte> zeros = stackalloc byte[Math.Min(byteCount, 64)];
        zeros.Clear();
        Span<byte> sink = stackalloc byte[zeros.Length];

        int remaining = byteCount;
        while (remaining > 0)
        {
            int chunk = Math.Min(remaining, zeros.Length);
            Transform(zeros[..chunk], sink[..chunk]);
            remaining -= chunk;
        }
    }

    private static void IncrementCounterBigEndian(byte[] counter)
    {
        for (int i = 15; i >= 0; i--)
        {
            if (++counter[i] != 0)
                break;
        }
    }

    public void Dispose()
    {
        if (_disposed)
            return;

        _disposed = true;
        _ecb.Dispose();
        _aes.Dispose();
        CryptographicOperations.ZeroMemory(_counter);
        CryptographicOperations.ZeroMemory(_keystream);
    }
}
