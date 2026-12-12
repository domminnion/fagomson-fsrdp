using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Microsoft.Win32;
using Microsoft.Win32.SafeHandles;
using Fagomson.SshServer.Deploy.Core.Localization;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal static class WindowsShadowPolicyService
{
    internal const string PolicyPath = @"SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services";
    internal sealed record Snapshot(string Computer, int? EffectiveValue, int? LocalValue,
        string EffectiveDescription, string LocalDescription, bool CanEdit, string Reason, string Token, bool LocalRead = true);
    internal sealed record ChangeResult(bool Changed, Snapshot Policy, string Message);
    internal interface IStore
    {
        int? ReadEffective();
        int? ReadLocal();
        void WriteEffective(int? value);
        void WriteLocal(int? value);
    }

    private static string T(string ru, string en) => DeployLanguage.Text(ru, en);
    internal static bool IsValid(int? value) => value is null or >= 0 and <= 4;
    internal static int? Encode(string mode, string? consent)
    {
        if (mode is "default" or "disabled")
        {
            if (consent is not null) throw new ArgumentException(T(
                "Для default/disabled параметр consent не используется.",
                "Do not specify consent for default/disabled."));
            return mode == "default" ? null : 0;
        }
        if (mode is not ("view" or "control") || consent is not ("required" or "not-required"))
            throw new ArgumentException(T(
                "Укажите mode: default, disabled, view или control. Для view/control явно укажите consent: required или not-required.",
                "Use mode default, disabled, view or control. For view/control explicitly set consent required or not-required."));
        return mode == "view" ? (consent == "required" ? 3 : 4) : (consent == "required" ? 1 : 2);
    }

    internal static string Describe(int? value) => value switch
    {
        null => T("Не задано; по умолчанию управление с согласием пользователя",
                  "Not configured; control with user consent by default"),
        0 => T("Просмотр и управление запрещены", "Viewing and control disabled"),
        1 => T("Просмотр и управление с согласием пользователя", "Viewing and control with user consent"),
        2 => T("Просмотр и управление без обязательного согласия", "Viewing and control without required consent"),
        3 => T("Только просмотр с согласием пользователя", "View only with user consent"),
        4 => T("Только просмотр без обязательного согласия", "View only without required consent"),
        _ => T("Неизвестное значение или тип политики", "Unknown policy value or type")
    };

    internal static int? ReadEffectiveValue()
    {
        using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
        return ReadValue(root);
    }

    private static int? ReadValue(RegistryKey root)
    {
        using var key = root.OpenSubKey(PolicyPath);
        var value = key?.GetValue("Shadow", null, RegistryValueOptions.DoNotExpandEnvironmentNames);
        if (value is null) return null;
        return key!.GetValueKind("Shadow") == RegistryValueKind.DWord && value is int number && IsValid(number)
            ? number : -1;
    }

    private static void WriteValue(RegistryKey root, int? value)
    {
        if (value.HasValue)
        {
            using var key = root.CreateSubKey(PolicyPath, true)
                ?? throw new UnauthorizedAccessException("Cannot open the local Shadow policy.");
            key.SetValue("Shadow", value.Value, RegistryValueKind.DWord);
            key.Flush();
        }
        else
        {
            using var key = root.OpenSubKey(PolicyPath, true);
            key?.DeleteValue("Shadow", false);
            key?.Flush();
        }
    }

    internal static Snapshot Inspect() => OnSta(() =>
    {
        int? effective = -1;
        try
        {
            effective = ReadEffectiveValue();
            using var store = new LocalStore(false);
            var local = store.ReadLocal();
            var block = EditBlock();
            if (block.Length != 0) return State(effective, local, false, block);
            return State(effective, local, IsValid(effective) && IsValid(local) && store.MachineEnabled,
                !store.MachineEnabled ? T("Машинная часть локальной групповой политики отключена. Менеджер её не включает.",
                    "The computer section of Local Group Policy is disabled. The manager does not enable it.") :
                !IsValid(effective) || !IsValid(local) ? T("Неизвестная политика: изменение заблокировано.",
                    "Unknown policy: editing is blocked.") :
                effective != local ? T("Значение в реестре отличается от локальной групповой политики. Применение согласует оба значения.",
                    "The registry value differs from Local Group Policy. Applying will align both values.") :
                T("Локальная настройка этого компьютера. Подключение shadow здесь не проверяется.",
                    "Local setting on this computer. Shadow connectivity is not tested here."));
        }
        catch (Exception error)
        {
            return State(effective, -1, false, T("Изменение недоступно: ", "Editing unavailable: ") + error.Message, localRead: false);
        }
    });

    private static Snapshot State(int? effective, int? local, bool canEdit, string reason, bool localRead = true) =>
        new(Environment.MachineName, effective, local, Describe(effective),
            localRead ? Describe(local) : T("Не удалось прочитать", "Could not read"),
            canEdit, reason, Fingerprint(Environment.MachineName, effective, local, canEdit), localRead);

    internal static string Fingerprint(string computer, int? effective, int? local, bool canEdit) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(
            computer + "|" + effective?.ToString() + "|" + local?.ToString() + "|" + canEdit)));

    internal static ChangeResult Apply(int? desired, string expectedToken) => OnSta(() =>
    {
        WindowsManagerOwnership.RequireOwner();
        if (!IsValid(desired)) throw new ArgumentOutOfRangeException(nameof(desired));
        if (string.IsNullOrWhiteSpace(expectedToken)) throw new ArgumentException("Expected policy token is required.");
        var block = EditBlock();
        if (block.Length != 0) throw new InvalidOperationException(block);
        var section = EnterCriticalPolicySection(true);
        if (section == IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        try
        {
            // Serialize with normal Group Policy refresh, but never force a refresh
            // of unrelated policies or restart Remote Desktop Services.
            using var store = new LocalStore(true);
            var beforeEffective = store.ReadEffective();
            var beforeLocal = store.ReadLocal();
            block = EditBlock();
            if (block.Length != 0 || !store.MachineEnabled || !IsValid(beforeEffective) || !IsValid(beforeLocal))
                throw new InvalidOperationException(block.Length != 0 ? block :
                    T("Политика недоступна для безопасного изменения.", "Policy cannot be safely changed."));
            if (expectedToken != Fingerprint(Environment.MachineName, beforeEffective, beforeLocal, true))
                throw new InvalidOperationException(T("Политика изменилась. Обновите состояние и подтвердите заново.",
                    "Policy changed. Refresh the state and confirm again."));
            var changed = UpdateStore(store, beforeEffective, beforeLocal, desired);
            WindowsManagerAudit.Write("shadow.policy", changed ? "changed:" + (desired?.ToString() ?? "default") : "unchanged");
            var state = State(desired, desired, true, T("Локальная политика сохранена.", "Local policy saved."));
            return new ChangeResult(changed, state, (changed
                ? T("Настройка сохранена. Повторите подключение shadow.", "Setting saved. Retry the shadow connection.")
                : T("Эта настройка уже применена.", "This setting is already applied.")) + " " +
                T("Служба RDP не перезапускалась, сеансы не завершались. Результат подключения показывает Windows.",
                  "RDP services were not restarted and sessions were not ended. Windows reports the connection result."));
        }
        finally { LeaveCriticalPolicySection(section); }
    });

    // Shared transaction, injectable for tests without touching Windows policy.
    internal static bool UpdateStore(IStore store, int? beforeEffective, int? beforeLocal, int? desired)
    {
        if (!IsValid(beforeEffective) || !IsValid(beforeLocal) || !IsValid(desired))
            throw new InvalidOperationException("Unknown policy cannot be overwritten.");
        if (store.ReadEffective() != beforeEffective || store.ReadLocal() != beforeLocal)
            throw new InvalidOperationException("Policy changed before writing.");
        if (beforeEffective == desired && beforeLocal == desired) return false;
        var localAttempted = false;
        try
        {
            if (beforeLocal != desired)
            {
                localAttempted = true;
                store.WriteLocal(desired);
            }
            var live = store.ReadEffective();
            if (live != beforeEffective && live != desired)
                throw new InvalidOperationException("Policy changed during writing.");
            if (live != desired) store.WriteEffective(desired);
            if (store.ReadLocal() != desired || store.ReadEffective() != desired)
                throw new InvalidOperationException("Windows did not retain the requested policy.");
            return true;
        }
        catch (Exception error)
        {
            var restored = true;
            try
            {
                var local = store.ReadLocal();
                if (localAttempted && (local == desired || local == beforeLocal))
                    store.WriteLocal(beforeLocal);
                else if (local != beforeLocal) restored = false;
            }
            catch { restored = false; }
            try
            {
                var live = store.ReadEffective();
                if (live == desired && live != beforeEffective) store.WriteEffective(beforeEffective);
                else if (live != beforeEffective) restored = false;
                restored &= store.ReadLocal() == beforeLocal && store.ReadEffective() == beforeEffective;
            }
            catch { restored = false; }
            WindowsManagerAudit.Write("shadow.policy", restored ? "failed-restored" : "failed-check-required",
                errorType: error.GetType().Name);
            throw new InvalidOperationException(T("Настройку не удалось применить. ", "Could not apply the setting. ") +
                (restored ? T("Прежние значения восстановлены. ", "Previous values restored. ") :
                    T("Полный откат не подтверждён. Обновите состояние и проверьте политику Windows. ",
                      "Full rollback is not confirmed. Refresh the state and inspect Windows policy. ")) + error.Message, error);
        }
    }

    private static string EditBlock()
    {
        using var identity = WindowsIdentity.GetCurrent();
        if (!new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator))
            return T("Нужны права администратора Windows.", "Windows administrator rights are required.");
        var result = NetGetJoinInformation(null, out var buffer, out var status);
        try
        {
            if (result != 0) throw new Win32Exception(result);
            if (status == 3) return T(
                "Компьютер входит в домен. Здесь доступен только просмотр; измените shadow в управляющей групповой политике домена.",
                "Domain-joined computer: read-only here. Change shadow in the governing domain Group Policy.");
            if (status is not (1 or 2)) return T("Не удалось определить управление компьютером.",
                "Could not determine computer management.");
        }
        finally { if (buffer != IntPtr.Zero) NetApiBufferFree(buffer); }
        if (Environment.OSVersion.Version >= new Version(6, 3))
        {
            try
            {
                var hr = IsDeviceRegisteredWithManagement(out var registered, 0, IntPtr.Zero);
                if (hr != 0) throw new InvalidOperationException(T("Не удалось проверить MDM: 0x", "Could not check MDM: 0x") + hr.ToString("X8"));
                using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
                using var policy = root.OpenSubKey(@"SOFTWARE\Microsoft\PolicyManager\current\device\ADMX_TerminalServer");
                using var policyNode = root.OpenSubKey(@"SOFTWARE\Microsoft\PolicyManager\current\device\ADMX_TerminalServer\TS_REMOTEControl_2");
                var shadowManaged = policy?.GetValue("TS_REMOTEControl_2_ProviderSet") is int providerSet && providerSet != 0 ||
                    policy?.GetValue("TS_REMOTEControl_2_WinningProvider") is string provider && !string.IsNullOrWhiteSpace(provider) ||
                    policy?.GetValue("TS_REMOTEControl_2") is not null || policyNode?.ValueCount > 0;
                if (ShouldBlockMdm(registered, shadowManaged))
                    return T("Политика shadow поступает через MDM. Измените её в управляющей политике организации.",
                        "Shadow policy is delivered by MDM. Change it in the organization's governing policy.");
            }
            catch (DllNotFoundException) when (IsWindowsServer()) { }
            catch (EntryPointNotFoundException) when (IsWindowsServer()) { }
        }
        return "";
    }

    internal static bool ShouldBlockMdm(bool registered, bool shadowManaged) => registered && shadowManaged;

    private static bool IsWindowsServer()
    {
        using var key = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\ProductOptions");
        return key?.GetValue("ProductType") is string type && type is "ServerNT" or "LanmanNT";
    }

    [DllImport("MDMRegistration.dll", CharSet = CharSet.Unicode)]
    private static extern int IsDeviceRegisteredWithManagement(
        [MarshalAs(UnmanagedType.Bool)] out bool registered, uint length, IntPtr upn);

    private static T OnSta<T>(Func<T> action)
    {
        if (Thread.CurrentThread.GetApartmentState() == ApartmentState.STA) return action();
        T result = default!;
        Exception? failure = null;
        var thread = new Thread(() => { try { result = action(); } catch (Exception error) { failure = error; } });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (failure is not null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(failure).Throw();
        return result;
    }

    private sealed class LocalStore : IStore, IDisposable
    {
        private IGroupPolicyObject? _gpo;
        private RegistryKey? _root;
        internal bool MachineEnabled { get; }
        internal LocalStore(bool writable)
        {
            try
            {
                var type = Type.GetTypeFromCLSID(new Guid("EA502722-A23D-11D1-A7D3-0000F87571E3"), true)!;
                _gpo = (IGroupPolicyObject)Activator.CreateInstance(type)!;
                _gpo.OpenLocalMachineGPO(writable ? 1u : 3u);
                _gpo.GetOptions(out var options);
                MachineEnabled = (options & 2) == 0;
                _gpo.GetRegistryKey(2, out var handle);
                _root = RegistryKey.FromHandle(new SafeRegistryHandle(handle, true), RegistryView.Registry64);
            }
            catch { Dispose(); throw; }
        }
        public int? ReadLocal() => ReadValue(_root!);
        public int? ReadEffective() => ReadEffectiveValue();
        public void WriteLocal(int? value)
        {
            WriteValue(_root!, value);
            var extension = new Guid("35378EAC-683F-11D2-A89A-00C04FBBCFA2");
            var editor = new Guid("437B4E76-B926-49D8-8A3B-348B095C60E9");
            // Keep the registry extension registered: it may own unrelated settings.
            _gpo!.Save(true, true, ref extension, ref editor);
        }
        public void WriteEffective(int? value)
        {
            using var root = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Registry64);
            WriteValue(root, value);
        }
        public void Dispose()
        {
            _root?.Dispose(); _root = null;
            if (_gpo is not null) { Marshal.FinalReleaseComObject(_gpo); _gpo = null; }
        }
    }

    [ComImport, Guid("EA502723-A23D-11D1-A7D3-0000F87571E3"), InterfaceType(ComInterfaceType.InterfaceIsIUnknown)]
    private interface IGroupPolicyObject
    {
        void New([MarshalAs(UnmanagedType.LPWStr)] string domain, [MarshalAs(UnmanagedType.LPWStr)] string display, uint flags);
        void OpenDSGPO([MarshalAs(UnmanagedType.LPWStr)] string path, uint flags);
        void OpenLocalMachineGPO(uint flags);
        void OpenRemoteMachineGPO([MarshalAs(UnmanagedType.LPWStr)] string computer, uint flags);
        void Save([MarshalAs(UnmanagedType.Bool)] bool machine, [MarshalAs(UnmanagedType.Bool)] bool add, ref Guid extension, ref Guid editor);
        void Delete();
        void GetName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int length);
        void GetDisplayName([MarshalAs(UnmanagedType.LPWStr)] StringBuilder name, int length);
        void SetDisplayName([MarshalAs(UnmanagedType.LPWStr)] string name);
        void GetPath([MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int length);
        void GetDSPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int length);
        void GetFileSysPath(uint section, [MarshalAs(UnmanagedType.LPWStr)] StringBuilder path, int length);
        void GetRegistryKey(uint section, out IntPtr key);
        void GetOptions(out uint options);
    }
    [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
    private static extern int NetGetJoinInformation(string? server, out IntPtr name, out int status);
    [DllImport("netapi32.dll")] private static extern int NetApiBufferFree(IntPtr buffer);
    [DllImport("userenv.dll", SetLastError = true)]
    private static extern IntPtr EnterCriticalPolicySection([MarshalAs(UnmanagedType.Bool)] bool machine);
    [DllImport("userenv.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool LeaveCriticalPolicySection(IntPtr section);
}
