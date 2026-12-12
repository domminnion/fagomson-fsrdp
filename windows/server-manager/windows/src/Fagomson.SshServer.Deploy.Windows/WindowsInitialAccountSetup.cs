using System.Windows;
using Fagomson.SshServer.Deploy.Windows.Services;

namespace Fagomson.SshServer.Deploy.Windows;

internal static class WindowsInitialAccountSetup
{
    internal static async Task<bool> OfferAsync(Window owner, bool newServer, Func<bool> isClosed, bool vaultOnlyByDefault = false)
    {
        var offer = await Task.Run(() => WindowsManagerOwnership.ShouldOfferInitialAccountSetup(recoverLegacyTransition: !newServer));
        if (!offer || isClosed()) return false;

        if (!newServer)
        {
            var rotation = new WindowsPersonalSshRotationWindow { Owner = owner };
            rotation.ShowDialog();
            return rotation.Applied;
        }

        var plan = await Task.Run(WindowsManagerOwnership.PlanBulkAccountAdoption);
        if (isClosed()) return false;
        if (plan.Candidates.Count == 0)
        {
            await Task.Run(WindowsManagerOwnership.CompleteInitialAccountSetup);
            return false;
        }

        var packages = await Task.Run(WindowsAccountPackageBatch.Inspect);
        if (isClosed()) return false;
        var adoption = new BulkAccountAdoptionWindow(plan, packages, vaultOnlyByDefault: vaultOnlyByDefault) { Owner = owner };
        adoption.ShowDialog();
        if (adoption.AdoptedCount == 0) return false;
        await Task.Run(WindowsManagerOwnership.CompleteInitialAccountSetup);
        return true;
    }
}
