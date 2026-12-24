using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Threading.Tasks;

namespace FreshRoot;

public sealed partial class GameServer
{
    internal object BatchItemGrantCatalog()
    {
        if(_pending==null||_handoff==null)throw new InvalidDataException("Full authentication pipeline required.");
        return new {delivery="offline-inventory",itemIds=BatchItemCatalog.Items(),
            maxRecipients=BatchItemGrantPlan.MaxRecipients,maxCountPerRecipient=BatchItemGrantPlan.MaxCount,
            maxTotalCount=BatchItemGrantPlan.MaxTotal,stackLimit=BatchItemGrantPlan.StackLimit};
    }

    internal async Task<BatchItemReceipt> BatchItemGrantAsync(BatchItemGrantPlan plan,bool preview)
    {
        if(_pending==null||_handoff==null)throw new InvalidDataException("Full authentication pipeline required.");
        // Same gate as credential redemption/selection and all gameplay packet
        // dispatch. No target account may hold a selected or unselected session.
        if(!await _testCommandGate.WaitAsync(TimeSpan.FromSeconds(2)))
            throw new InvalidDataException("Server busy; no batch action started.");
        try
        {
            // Lost reply/retry must return durable historic receipt even if a
            // recipient subsequently consumes the item, logs in or is deleted.
            var earlier=_store.ReadExistingBatchItemReceipt(plan);
            if(earlier!=null)return earlier;
            var accounts=plan.Recipients.Select(r=>r.AccountId).ToHashSet(StringComparer.Ordinal);
            var ids=plan.Recipients.Select(r=>r.CharacterId).ToHashSet();
            if(_credentialSessions.Keys.Any(s=>s.Account!=null&&accounts.Contains(s.Account))||
                _online.Any(x=>ids.Contains(x.Key)||(x.Value.Account!=null&&accounts.Contains(x.Value.Account))))
                throw new InvalidDataException("Batch requires all recipient accounts fully offline.");
            var result=preview?_store.PreviewBatchItems(plan):_store.CommitBatchItems(plan);
            // Preview never issues a receipt; commit is already persisted and
            // does not require network notification or individual grants.
            if(result.Committed&&!result.Replayed)_log.Write("GM bounded offline inventory grant committed.");
            return result;
        }
        finally{_testCommandGate.Release();}
    }
}
