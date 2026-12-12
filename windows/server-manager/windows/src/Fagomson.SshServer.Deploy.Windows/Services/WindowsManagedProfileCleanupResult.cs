using System;
using System.Collections.Generic;

namespace Fagomson.SshServer.Deploy.Windows.Services;

internal sealed class WindowsManagedProfileCleanupResult
{
	public bool ProfilePackageRemoved { get; init; }

	public bool ManagedKeyRemoved { get; init; }

	public IReadOnlyList<string> Warnings { get; init; } = Array.Empty<string>();
}
