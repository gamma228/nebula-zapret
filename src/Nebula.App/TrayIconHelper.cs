using System.Drawing;
using System.Drawing.Drawing2D;
using Nebula.Core.Engine;

namespace Nebula.App;

/// <summary>Генерирует чёткую иконку Nebula для системного трея с индикатором состояния.</summary>
public static class TrayIconHelper
{
    public static Icon CreateIcon(EngineState state)
    {
        using var bmp = new Bitmap(32, 32);
        using var g = Graphics.FromImage(bmp);
        g.SmoothingMode = SmoothingMode.AntiAlias;
        g.Clear(Color.Transparent);

        // Тёмный круг-основа
        using (var bg = new SolidBrush(Color.FromArgb(18, 23, 34)))
            g.FillEllipse(bg, 1, 1, 30, 30);

        // Внешнее орбитальное кольцо
        var ringColor = state switch
        {
            EngineState.Running => Color.FromArgb(52, 211, 153),
            EngineState.Starting => Color.FromArgb(245, 158, 11),
            EngineState.Faulted => Color.FromArgb(248, 113, 113),
            _ => Color.FromArgb(110, 139, 255)
        };

        using (var pen = new Pen(ringColor, 2.4f))
            g.DrawEllipse(pen, 4, 4, 24, 24);

        // Центральное ядро Nebula
        using (var core = new SolidBrush(ringColor))
            g.FillEllipse(core, 11, 11, 10, 10);

        IntPtr hIcon = bmp.GetHicon();
        try
        {
            using var tmp = Icon.FromHandle(hIcon);
            return (Icon)tmp.Clone();
        }
        finally
        {
            DestroyIcon(hIcon);
        }
    }

    [System.Runtime.InteropServices.DllImport("user32.dll", SetLastError = true)]
    [return: System.Runtime.InteropServices.MarshalAs(System.Runtime.InteropServices.UnmanagedType.Bool)]
    private static extern bool DestroyIcon(IntPtr hIcon);
}
