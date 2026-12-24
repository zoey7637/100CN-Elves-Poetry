using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;

namespace Elf.GmWeb.Planning;

// Pure preparation for the bounded offline ordinary inventory batch contract.
// Read-only preview may call this pure helper; no grant route, inventory access or persistence here.
// A successful plan still needs account ownership, item-catalog and policy verification
// plus a durable backend transaction. A digest alone does not implement idempotency.
internal sealed record BatchGrantRecipient(int CharacterId, string AccountId);

internal sealed class BatchGrantPlan
{
    public const int MaxRecipients = 20;
    public const int MaxCountPerRecipient = 1000;
    public const int MaxTotalCount = 20000;
    public const int MaxReasonLength = 120;
    public const string FingerprintVersion = "gm-batch-plan-v1";

    private static readonly UTF8Encoding StrictUtf8 = new(false, true);

    public Guid RequestId { get; }
    public IReadOnlyList<BatchGrantRecipient> Recipients { get; }
    public int ItemId { get; }
    public int CountPerRecipient { get; }
    public int TotalCount { get; }
    public string Reason { get; }
    public string Fingerprint { get; }

    private BatchGrantPlan(Guid requestId, BatchGrantRecipient[] recipients, int itemId, int count, string reason)
    {
        RequestId = requestId;
        Recipients = Array.AsReadOnly(recipients);
        ItemId = itemId;
        CountPerRecipient = count;
        TotalCount = checked(recipients.Length * count);
        Reason = reason;
        Fingerprint = ComputeFingerprint();
    }

    public static BatchGrantPlan Prepare(Guid requestId, IEnumerable<BatchGrantRecipient> recipients,
        long itemId, int countPerRecipient, string reason)
    {
        if (requestId == Guid.Empty) throw new InvalidDataException("Batch request id is required.");
        if (itemId <= 0 || itemId > int.MaxValue) throw new InvalidDataException("Item number is outside candidate range.");
        if (countPerRecipient < 1 || countPerRecipient > MaxCountPerRecipient)
            throw new InvalidDataException("Per-recipient quantity is outside candidate limit.");
        if (!ValidText(reason, MaxReasonLength))
            throw new InvalidDataException("Reason must be present, within limit, and free of control characters.");

        if (recipients is null) throw new InvalidDataException("Explicit recipients are required.");
        // Read no more than limit+1 even if an accidental lazy sequence is unbounded.
        var rows = recipients.Take(MaxRecipients + 1).ToArray();
        if (rows.Length == 0 || rows.Length > MaxRecipients)
            throw new InvalidDataException("Number of recipients is outside candidate limit.");
        if (checked(rows.Length * countPerRecipient) > MaxTotalCount)
            throw new InvalidDataException("Aggregate item quantity exceeds candidate limit.");

        var seen = new HashSet<int>();
        foreach (var row in rows)
        {
            if (row == null || row.CharacterId <= 0 || !ValidText(row.AccountId, 128) ||
                !string.Equals(row.AccountId, row.AccountId.Trim(), StringComparison.Ordinal))
                throw new InvalidDataException("Recipient requires explicit character number and exact account identity.");
            // A repeated character is ambiguous even if the supplied accounts differ.
            if (!seen.Add(row.CharacterId))
                throw new InvalidDataException("Duplicate character in recipient list.");
        }
        Array.Sort(rows, (a, b) => a.CharacterId.CompareTo(b.CharacterId));
        return new BatchGrantPlan(requestId, rows, (int)itemId, countPerRecipient, reason.Trim());
    }

    public bool IsIdenticalReplayOf(BatchGrantPlan earlier)
    {
        // Both request ID and verified canonical content must match. Do not treat
        // distinct request IDs with the same content as duplicates automatically.
        return earlier != null && RequestId == earlier.RequestId &&
            CryptographicOperations.FixedTimeEquals(Convert.FromHexString(Fingerprint),
                Convert.FromHexString(earlier.Fingerprint));
    }

    private static bool ValidText(string? value, int limit)
    {
        if (string.IsNullOrWhiteSpace(value) || value.Length > limit || value.Any(char.IsControl))
            return false;
        try { StrictUtf8.GetByteCount(value); return true; }
        catch (EncoderFallbackException) { return false; }
    }

    private string ComputeFingerprint()
    {
        // Explicit schema version + ordered properties + recipients sorted by ID.
        // This specifies the exact .NET canonical format used for future durable checks.
        // Do not log the fingerprint/target/reason, or use them as authentication.
        using var bytes = new MemoryStream();
        using (var writer = new Utf8JsonWriter(bytes))
        {
            writer.WriteStartObject();
            writer.WriteString("schema", FingerprintVersion);
            writer.WriteNumber("itemId", ItemId);
            writer.WriteNumber("countPerRecipient", CountPerRecipient);
            writer.WriteString("reason", Reason);
            writer.WriteStartArray("recipients");
            foreach (var recipient in Recipients)
            {
                writer.WriteStartObject();
                writer.WriteNumber("characterId", recipient.CharacterId);
                writer.WriteString("accountId", recipient.AccountId);
                writer.WriteEndObject();
            }
            writer.WriteEndArray();
            writer.WriteEndObject();
        }
        return Convert.ToHexString(SHA256.HashData(bytes.ToArray()));
    }
}
