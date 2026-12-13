using System.Windows;
using System.Windows.Media;
using Nebula.Core.Models;

namespace Nebula.App.Theme;

public static class ThemeManager
{
    public static void Apply(ResourceDictionary resources, NebulaTheme theme)
    {
        if (theme == NebulaTheme.Graphite)
        {
            SetColor(resources, "CanvasColor", "#101216");
            SetColor(resources, "RailColor", "#13161C");
            SetColor(resources, "SurfaceColor", "#181C24");
            SetColor(resources, "ElevatedColor", "#212733");
            SetColor(resources, "HoverColor", "#283040");
            SetColor(resources, "BorderColor", "#2A3242");
            SetColor(resources, "AccentColor", "#7C98C8");
            SetColor(resources, "AccentHoverColor", "#92ACE0");
            SetColor(resources, "AccentSubtleColor", "#1E2738");
        }
        else
        {
            SetColor(resources, "CanvasColor", "#0B0E14");
            SetColor(resources, "RailColor", "#0E121A");
            SetColor(resources, "SurfaceColor", "#121722");
            SetColor(resources, "ElevatedColor", "#1A2131");
            SetColor(resources, "HoverColor", "#222B40");
            SetColor(resources, "BorderColor", "#232C3F");
            SetColor(resources, "AccentColor", "#6E8BFF");
            SetColor(resources, "AccentHoverColor", "#86A0FF");
            SetColor(resources, "AccentSubtleColor", "#1A223B");
        }
    }

    private static void SetColor(ResourceDictionary resources, string key, string hex)
    {
        var color = (System.Windows.Media.Color)System.Windows.Media.ColorConverter.ConvertFromString(hex);
        resources[key] = color;

        var brushKey = key.Replace("Color", "Brush", StringComparison.Ordinal);
        resources[brushKey] = new SolidColorBrush(color);
    }
}
