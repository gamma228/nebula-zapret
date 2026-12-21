using System.Text;

namespace Nebula.Core.Telegram;

/// <summary>
/// Чистая реализация генератора QR-кодов (ISO/IEC 18004, Byte Mode, Error Correction Level L,
/// версии 1..10 до 271 байта UTF-8) без внешних зависимостей.
/// Используется для генерации сканируемого QR-кода tg://proxy прямо в интерфейсе Nebula.
/// </summary>
public static class QrCodeEncoder
{
    // (DataCodewords, EcCodewordsPerBlock, NumBlocks, AlignmentCenters) для EC Level L, версии 1..10
    private static readonly (int TotalData, int EcPerBlock, int Blocks, int[] Align)[] VersionTable =
    [
        (0, 0, 0, []), // 0 unused
        (19, 7, 1, []), // v1 (21x21)
        (34, 10, 1, [6, 18]), // v2 (25x25)
        (55, 15, 1, [6, 22]), // v3 (29x29)
        (80, 20, 1, [6, 26]), // v4 (33x33)
        (108, 26, 1, [6, 30]), // v5 (37x37)
        (136, 18, 2, [6, 34]), // v6 (41x41)
        (156, 20, 2, [6, 22, 38]), // v7 (45x45)
        (194, 24, 2, [6, 24, 42]), // v8 (49x49)
        (232, 30, 2, [6, 26, 46]), // v9 (53x53)
        (274, 18, 4, [6, 28, 50]) // v10 (57x57) — 2 blocks of 68 + 2 blocks of 69 (handled below)
    ];

    /// <summary>Кодирует текст (UTF-8, до 271 байта) в квадратную матрицу модулей QR-кода (true = тёмный модуль).</summary>
    public static bool[,] Encode(string text)
    {
        var payload = Encoding.UTF8.GetBytes(text ?? string.Empty);
        int version = SelectVersion(payload.Length);
        int size = 17 + version * 4;

        var info = VersionTable[version];
        var dataCodewords = BuildDataCodewords(payload, version, info.TotalData);
        var fullStream = InterleaveWithEcc(dataCodewords, info.Blocks, info.EcPerBlock);

        var baseModules = new bool[size, size];
        var isFunction = new bool[size, size];

        DrawFunctionPatterns(baseModules, isFunction, version, size, info.Align);
        PlaceDataBits(baseModules, isFunction, fullStream, size);

        // Выбираем маску 0..7 с минимальным штрафом ISO/IEC 18004
        int bestMask = 0;
        int bestPenalty = int.MaxValue;
        bool[,]? bestMatrix = null;

        for (int mask = 0; mask < 8; mask++)
        {
            var candidate = (bool[,])baseModules.Clone();
            ApplyMask(candidate, isFunction, size, mask);
            DrawFormatBits(candidate, size, mask);
            int penalty = EvaluatePenalty(candidate, size);
            if (penalty < bestPenalty)
            {
                bestPenalty = penalty;
                bestMask = mask;
                bestMatrix = candidate;
            }
        }

        _ = bestMask;
        return bestMatrix!;
    }

    private static int SelectVersion(int byteCount)
    {
        for (int v = 1; v < VersionTable.Length; v++)
        {
            int countBits = v <= 9 ? 8 : 16;
            int neededBits = 4 + countBits + byteCount * 8;
            if (neededBits <= VersionTable[v].TotalData * 8)
                return v;
        }

        throw new ArgumentException($"QR payload too long ({byteCount} bytes, max 271 bytes).", nameof(byteCount));
    }

    private static byte[] BuildDataCodewords(byte[] payload, int version, int totalDataCodewords)
    {
        var bits = new List<bool>(totalDataCodewords * 8);

        void AppendBits(int value, int bitCount)
        {
            for (int i = bitCount - 1; i >= 0; i--)
                bits.Add(((value >> i) & 1) != 0);
        }

        // Byte mode indicator = 0100
        AppendBits(0b0100, 4);
        AppendBits(payload.Length, version <= 9 ? 8 : 16);
        foreach (byte b in payload)
            AppendBits(b, 8);

        int capacityBits = totalDataCodewords * 8;
        int terminator = Math.Min(4, capacityBits - bits.Count);
        AppendBits(0, terminator);

        while (bits.Count % 8 != 0)
            bits.Add(false);

        var bytes = new byte[totalDataCodewords];
        int byteCount = bits.Count / 8;
        for (int i = 0; i < byteCount; i++)
        {
            byte val = 0;
            for (int b = 0; b < 8; b++)
            {
                if (bits[i * 8 + b])
                    val |= (byte)(1 << (7 - b));
            }

            bytes[i] = val;
        }

        // Pad codewords 0xEC, 0x11
        bool toggle = true;
        for (int i = byteCount; i < totalDataCodewords; i++)
        {
            bytes[i] = toggle ? (byte)0xEC : (byte)0x11;
            toggle = !toggle;
        }

        return bytes;
    }

    private static byte[] InterleaveWithEcc(byte[] data, int numBlocks, int ecPerBlock)
    {
        int shortBlockLen = data.Length / numBlocks;
        int numLongBlocks = data.Length % numBlocks;
        int numShortBlocks = numBlocks - numLongBlocks;

        var dataBlocks = new byte[numBlocks][];
        var eccBlocks = new byte[numBlocks][];
        var genPoly = ComputeReedSolomonGenerator(ecPerBlock);

        int offset = 0;
        for (int b = 0; b < numBlocks; b++)
        {
            int len = shortBlockLen + (b >= numShortBlocks ? 1 : 0);
            var block = new byte[len];
            Array.Copy(data, offset, block, 0, len);
            offset += len;

            dataBlocks[b] = block;
            eccBlocks[b] = ComputeReedSolomonRemainder(block, genPoly);
        }

        var result = new List<byte>(data.Length + numBlocks * ecPerBlock);
        int maxDataLen = shortBlockLen + (numLongBlocks > 0 ? 1 : 0);
        for (int i = 0; i < maxDataLen; i++)
        {
            for (int b = 0; b < numBlocks; b++)
            {
                if (i < dataBlocks[b].Length)
                    result.Add(dataBlocks[b][i]);
            }
        }

        for (int i = 0; i < ecPerBlock; i++)
        {
            for (int b = 0; b < numBlocks; b++)
                result.Add(eccBlocks[b][i]);
        }

        return result.ToArray();
    }

    private static byte[] ComputeReedSolomonGenerator(int degree)
    {
        var poly = new byte[degree];
        poly[degree - 1] = 1;
        byte root = 1;

        for (int i = 0; i < degree; i++)
        {
            for (int j = 0; j < degree; j++)
            {
                poly[j] = GfMultiply(poly[j], root);
                if (j + 1 < degree)
                    poly[j] ^= poly[j + 1];
            }

            root = GfMultiply(root, 0x02);
        }

        return poly;
    }

    private static byte[] ComputeReedSolomonRemainder(byte[] data, byte[] genPoly)
    {
        var rem = new byte[genPoly.Length];
        foreach (byte b in data)
        {
            byte factor = (byte)(b ^ rem[0]);
            Array.Copy(rem, 1, rem, 0, rem.Length - 1);
            rem[^1] = 0;
            for (int i = 0; i < genPoly.Length; i++)
                rem[i] ^= GfMultiply(genPoly[i], factor);
        }

        return rem;
    }

    private static byte GfMultiply(byte a, byte b)
    {
        int z = 0;
        for (int i = 7; i >= 0; i--)
        {
            z = (z << 1) ^ ((z >> 7) * 0x11D);
            z ^= ((b >> i) & 1) * a;
        }

        return (byte)z;
    }

    private static void DrawFunctionPatterns(bool[,] modules, bool[,] isFunction, int version, int size, int[] alignCenters)
    {
        // Timing patterns
        for (int i = 0; i < size; i++)
        {
            SetFunc(modules, isFunction, 6, i, i % 2 == 0);
            SetFunc(modules, isFunction, i, 6, i % 2 == 0);
        }

        // Three finder patterns + separators
        DrawFinder(modules, isFunction, size, 3, 3);
        DrawFinder(modules, isFunction, size, size - 4, 3);
        DrawFinder(modules, isFunction, size, 3, size - 4);

        // Alignment patterns
        int n = alignCenters.Length;
        for (int i = 0; i < n; i++)
        {
            for (int j = 0; j < n; j++)
            {
                if ((i == 0 && j == 0) || (i == 0 && j == n - 1) || (i == n - 1 && j == 0))
                    continue;
                DrawAlignment(modules, isFunction, alignCenters[i], alignCenters[j]);
            }
        }

        // Reserve format info areas (will be filled per mask)
        for (int i = 0; i <= 5; i++)
        {
            SetFunc(modules, isFunction, 8, i, false);
            SetFunc(modules, isFunction, i, 8, false);
        }
        SetFunc(modules, isFunction, 8, 7, false);
        SetFunc(modules, isFunction, 8, 8, false);
        SetFunc(modules, isFunction, 7, 8, false);

        for (int i = 0; i < 8; i++)
            SetFunc(modules, isFunction, size - 1 - i, 8, false);
        for (int i = 0; i < 7; i++)
            SetFunc(modules, isFunction, 8, size - 1 - i, false);

        // Dark module
        SetFunc(modules, isFunction, 8, size - 8, true);

        // Version info (required for versions >= 7)
        if (version >= 7)
            DrawVersionBits(modules, isFunction, version, size);
    }

    private static void DrawFinder(bool[,] modules, bool[,] isFunction, int size, int cx, int cy)
    {
        for (int dy = -4; dy <= 4; dy++)
        {
            for (int dx = -4; dx <= 4; dx++)
            {
                int x = cx + dx;
                int y = cy + dy;
                if (x < 0 || x >= size || y < 0 || y >= size)
                    continue;
                int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                bool dark = dist != 2 && dist != 4;
                SetFunc(modules, isFunction, x, y, dark);
            }
        }
    }

    private static void DrawAlignment(bool[,] modules, bool[,] isFunction, int cx, int cy)
    {
        for (int dy = -2; dy <= 2; dy++)
        {
            for (int dx = -2; dx <= 2; dx++)
            {
                int dist = Math.Max(Math.Abs(dx), Math.Abs(dy));
                SetFunc(modules, isFunction, cx + dx, cy + dy, dist != 1);
            }
        }
    }

    private static void DrawVersionBits(bool[,] modules, bool[,] isFunction, int version, int size)
    {
        int rem = version;
        for (int i = 0; i < 12; i++)
            rem = (rem << 1) ^ ((rem >> 11) * 0x1F25);
        int bits = (version << 12) | rem;

        for (int i = 0; i < 18; i++)
        {
            bool dark = ((bits >> i) & 1) != 0;
            int a = size - 11 + i % 3;
            int b = i / 3;
            SetFunc(modules, isFunction, a, b, dark);
            SetFunc(modules, isFunction, b, a, dark);
        }
    }

    private static void DrawFormatBits(bool[,] modules, int size, int mask)
    {
        // EC Level L format indicator = 01
        int data = (0b01 << 3) | mask;
        int rem = data;
        for (int i = 0; i < 10; i++)
            rem = (rem << 1) ^ ((rem >> 9) * 0x537);
        int bits = ((data << 10) | rem) ^ 0x5412;

        // First copy around top-left finder
        for (int i = 0; i <= 5; i++)
            modules[8, i] = ((bits >> i) & 1) != 0;
        modules[8, 7] = ((bits >> 6) & 1) != 0;
        modules[8, 8] = ((bits >> 7) & 1) != 0;
        modules[7, 8] = ((bits >> 8) & 1) != 0;
        for (int i = 9; i < 15; i++)
            modules[14 - i, 8] = ((bits >> i) & 1) != 0;

        // Second copy along top-right and bottom-left
        for (int i = 0; i < 8; i++)
            modules[size - 1 - i, 8] = ((bits >> i) & 1) != 0;
        for (int i = 8; i < 15; i++)
            modules[8, size - 15 + i] = ((bits >> i) & 1) != 0;
        modules[8, size - 8] = true;
    }

    private static void PlaceDataBits(bool[,] modules, bool[,] isFunction, byte[] data, int size)
    {
        int bitIdx = 0;
        int totalBits = data.Length * 8;

        for (int right = size - 1; right >= 1; right -= 2)
        {
            if (right == 6)
                right = 5;

            bool upward = ((right + 1) & 2) == 0;
            for (int vert = 0; vert < size; vert++)
            {
                int y = upward ? size - 1 - vert : vert;
                for (int j = 0; j < 2; j++)
                {
                    int x = right - j;
                    if (isFunction[x, y])
                        continue;

                    bool dark = false;
                    if (bitIdx < totalBits)
                    {
                        dark = ((data[bitIdx >> 3] >> (7 - (bitIdx & 7))) & 1) != 0;
                        bitIdx++;
                    }

                    modules[x, y] = dark;
                }
            }
        }
    }

    private static void ApplyMask(bool[,] modules, bool[,] isFunction, int size, int mask)
    {
        for (int y = 0; y < size; y++)
        {
            for (int x = 0; x < size; x++)
            {
                if (isFunction[x, y])
                    continue;

                bool invert = mask switch
                {
                    0 => (x + y) % 2 == 0,
                    1 => y % 2 == 0,
                    2 => x % 3 == 0,
                    3 => (x + y) % 3 == 0,
                    4 => (x / 3 + y / 2) % 2 == 0,
                    5 => x * y % 2 + x * y % 3 == 0,
                    6 => (x * y % 2 + x * y % 3) % 2 == 0,
                    7 => ((x + y) % 2 + x * y % 3) % 2 == 0,
                    _ => false
                };

                if (invert)
                    modules[x, y] = !modules[x, y];
            }
        }
    }

    private static int EvaluatePenalty(bool[,] m, int size)
    {
        int penalty = 0;

        // Adjacent modules in row/col with same color
        for (int y = 0; y < size; y++)
        {
            int runLen = 1;
            for (int x = 1; x < size; x++)
            {
                if (m[x, y] == m[x - 1, y])
                    runLen++;
                else
                {
                    if (runLen >= 5) penalty += 3 + (runLen - 5);
                    runLen = 1;
                }
            }
            if (runLen >= 5) penalty += 3 + (runLen - 5);
        }

        for (int x = 0; x < size; x++)
        {
            int runLen = 1;
            for (int y = 1; y < size; y++)
            {
                if (m[x, y] == m[x, y - 1])
                    runLen++;
                else
                {
                    if (runLen >= 5) penalty += 3 + (runLen - 5);
                    runLen = 1;
                }
            }
            if (runLen >= 5) penalty += 3 + (runLen - 5);
        }

        // 2x2 blocks of same color
        for (int y = 0; y < size - 1; y++)
        {
            for (int x = 0; x < size - 1; x++)
            {
                bool c = m[x, y];
                if (c == m[x + 1, y] && c == m[x, y + 1] && c == m[x + 1, y + 1])
                    penalty += 3;
            }
        }

        return penalty;
    }

    private static void SetFunc(bool[,] modules, bool[,] isFunction, int x, int y, bool dark)
    {
        modules[x, y] = dark;
        isFunction[x, y] = true;
    }
}
