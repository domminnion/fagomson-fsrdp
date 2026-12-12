using System.Windows;
using System.Windows.Markup;

namespace Fagomson.SshServer.Deploy.Windows;

internal static class ManagerDialogStyles
{
    public static void Apply(Window window)
    {
        var resources = (ResourceDictionary)XamlReader.Parse("""
            <ResourceDictionary xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
                                xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml">
              <Style TargetType="TextBox">
                <Setter Property="FontFamily" Value="Trebuchet MS"/>
                <Setter Property="FontSize" Value="14"/>
                <Setter Property="Foreground" Value="#153B4B"/>
                <Setter Property="Background" Value="White"/>
                <Setter Property="BorderBrush" Value="#BFD8E5"/>
                <Setter Property="Padding" Value="11,8"/>
                <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="TextBox">
                  <Border x:Name="Frame" CornerRadius="8" Background="{TemplateBinding Background}"
                          BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1">
                    <ScrollViewer x:Name="PART_ContentHost" Margin="{TemplateBinding Padding}"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsKeyboardFocusWithin" Value="True"><Setter TargetName="Frame" Property="BorderBrush" Value="#1677A8"/></Trigger>
                    <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Frame" Property="Opacity" Value="0.5"/></Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate></Setter.Value></Setter>
              </Style>
              <Style TargetType="PasswordBox">
                <Setter Property="FontFamily" Value="Trebuchet MS"/>
                <Setter Property="FontSize" Value="14"/>
                <Setter Property="Foreground" Value="#153B4B"/>
                <Setter Property="Background" Value="White"/>
                <Setter Property="BorderBrush" Value="#BFD8E5"/>
                <Setter Property="Padding" Value="11,8"/>
                <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="PasswordBox">
                  <Border x:Name="Frame" CornerRadius="8" Background="{TemplateBinding Background}"
                          BorderBrush="{TemplateBinding BorderBrush}" BorderThickness="1">
                    <ScrollViewer x:Name="PART_ContentHost" Margin="{TemplateBinding Padding}"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsKeyboardFocusWithin" Value="True"><Setter TargetName="Frame" Property="BorderBrush" Value="#1677A8"/></Trigger>
                    <Trigger Property="IsEnabled" Value="False"><Setter TargetName="Frame" Property="Opacity" Value="0.5"/></Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate></Setter.Value></Setter>
              </Style>
              <Style TargetType="TabItem">
                <Setter Property="Foreground" Value="#456576"/>
                <Setter Property="FontWeight" Value="Bold"/>
                <Setter Property="Padding" Value="18,11"/>
                <Setter Property="Margin" Value="0,0,8,10"/>
                <Setter Property="Template"><Setter.Value><ControlTemplate TargetType="TabItem">
                  <Border x:Name="Frame" CornerRadius="9" Background="#E5F0F4" BorderBrush="#C7DBE4"
                          BorderThickness="1" Padding="{TemplateBinding Padding}">
                    <ContentPresenter ContentSource="Header" RecognizesAccessKey="True" HorizontalAlignment="Center"/>
                  </Border>
                  <ControlTemplate.Triggers>
                    <Trigger Property="IsSelected" Value="True">
                      <Setter TargetName="Frame" Property="Background" Value="#DFF2EE"/>
                      <Setter TargetName="Frame" Property="BorderBrush" Value="#0D8E69"/>
                      <Setter Property="Foreground" Value="#0B654B"/>
                    </Trigger>
                    <Trigger Property="IsMouseOver" Value="True"><Setter TargetName="Frame" Property="Opacity" Value="0.85"/></Trigger>
                  </ControlTemplate.Triggers>
                </ControlTemplate></Setter.Value></Setter>
              </Style>
            </ResourceDictionary>
            """);
        window.Resources.MergedDictionaries.Add(resources);
    }
}
