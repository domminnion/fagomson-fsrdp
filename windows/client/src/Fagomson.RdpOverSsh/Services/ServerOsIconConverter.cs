using System.Globalization;
using System.Windows;
using System.Windows.Data;
using System.Windows.Media;
using System.Windows.Media.Imaging;

namespace Fagomson.RdpOverSsh.Services;

public sealed class ServerOsIconConverter : IValueConverter
{
    private static readonly Lazy<ImageSource> WindowsIcon = new Lazy<ImageSource>(CreateWindowsIcon);
    private static readonly Lazy<ImageSource> LinuxIcon = new Lazy<ImageSource>(CreateLinuxIcon);
    private static readonly Lazy<ImageSource> RouterOsIcon = new Lazy<ImageSource>(CreateRouterOsIcon);
    private static readonly Lazy<ImageSource> WinboxIcon = new Lazy<ImageSource>(CreateWinboxIcon);

    public object? Convert(object value, Type targetType, object parameter, CultureInfo culture)
    {
        var name = value as string;
        return string.IsNullOrWhiteSpace(name) ? null :
            GetSource(name);
    }

    public object ConvertBack(object value, Type targetType, object parameter, CultureInfo culture) =>
        Binding.DoNothing;

    public static ImageSource GetSource(bool windows) => windows ? WindowsIcon.Value : LinuxIcon.Value;

    public static ImageSource GetSource(string shortName) =>
        string.Equals(shortName, "RouterOS", StringComparison.OrdinalIgnoreCase)
            ? RouterOsIcon.Value : GetSource(shortName.StartsWith("Win", StringComparison.OrdinalIgnoreCase));

    public static ImageSource GetWinboxSource() => WinboxIcon.Value;

    private static ImageSource CreateRouterOsIcon()
    {
        var group = new DrawingGroup();
        var blue = new SolidColorBrush(Color.FromRgb(39, 112, 159));
        var pen = new Pen(blue, 1.4);
        group.Children.Add(new GeometryDrawing(null, pen, Geometry.Parse("M 3,8 L 3,2 M 13,8 L 13,2")));
        group.Children.Add(new GeometryDrawing(blue, null, new RectangleGeometry(new Rect(1, 7, 14, 7), 2, 2)));
        for (var x = 4; x <= 10; x += 3)
            group.Children.Add(new GeometryDrawing(Brushes.White, null, new RectangleGeometry(new Rect(x, 10, 1.5, 1.5))));
        group.Freeze();
        var image = new DrawingImage(group); image.Freeze(); return image;
    }

    private static ImageSource CreateWinboxIcon()
    {
        // A code-native Winbox action symbol, independent of an installed executable.
        var group = new DrawingGroup();
        group.Children.Add(new GeometryDrawing(new SolidColorBrush(Color.FromRgb(53, 145, 196)), null,
            new EllipseGeometry(new Point(24, 24), 22, 22)));
        group.Children.Add(new GeometryDrawing(null, new Pen(Brushes.White, 3),
            Geometry.Parse("M 11,10 C 9,29 19,38 38,34 M 16,8 C 14,25 23,31 39,28")));
        group.Children.Add(new GeometryDrawing(Brushes.White, null,
            Geometry.Parse("M 31,29 L 40,33 L 32,38 Z")));
        group.Freeze();
        var image = new DrawingImage(group); image.Freeze(); return image;
    }

    private static ImageSource CreateWindowsIcon()
    {
        var image = new BitmapImage();
        image.BeginInit();
        image.UriSource = new Uri("pack://application:,,,/FSRDP;component/Assets/FSRDP_Windows_3A.png", UriKind.Absolute);
        image.CacheOption = BitmapCacheOption.OnLoad;
        image.DecodePixelWidth = 96;
        image.EndInit();
        image.Freeze();
        return image;
    }

    private static ImageSource CreateLinuxIcon()
    {
        // Keep the existing penguin independent of fonts installed on Windows 7.
        var drawing = new DrawingGroup();
        drawing.Children.Add(new GeometryDrawing(Brushes.Goldenrod, null, new EllipseGeometry(new Point(4, 14), 3, 1.4)));
        drawing.Children.Add(new GeometryDrawing(Brushes.Goldenrod, null, new EllipseGeometry(new Point(12, 14), 3, 1.4)));
        drawing.Children.Add(new GeometryDrawing(Brushes.Black, null, new EllipseGeometry(new Point(8, 9), 5.5, 6)));
        drawing.Children.Add(new GeometryDrawing(Brushes.Black, null, new EllipseGeometry(new Point(8, 4.5), 4, 4)));
        drawing.Children.Add(new GeometryDrawing(Brushes.White, null, new EllipseGeometry(new Point(8, 10), 3.4, 4.2)));
        drawing.Children.Add(new GeometryDrawing(Brushes.White, null, new EllipseGeometry(new Point(6.5, 4.4), 1, 1.3)));
        drawing.Children.Add(new GeometryDrawing(Brushes.White, null, new EllipseGeometry(new Point(9.5, 4.4), 1, 1.3)));
        drawing.Children.Add(new GeometryDrawing(Brushes.Black, null, new EllipseGeometry(new Point(6.7, 4.6), .4, .65)));
        drawing.Children.Add(new GeometryDrawing(Brushes.Black, null, new EllipseGeometry(new Point(9.3, 4.6), .4, .65)));
        drawing.Children.Add(new GeometryDrawing(Brushes.Goldenrod, null, Geometry.Parse("M 5.8,6 L 10.2,6 L 8,8 Z")));
        drawing.Freeze();
        var image = new DrawingImage(drawing);
        image.Freeze();
        return image;
    }
}
