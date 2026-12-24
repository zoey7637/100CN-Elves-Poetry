namespace FreshRoot;

public sealed record AccountRow(string Id, long Created, string? PasswordHash)
{
    public long CredentialRevision { get; init; } = 1;
    public bool Banned { get; init; }
    public string? ModerationReason { get; init; }
    public long? ModerationChangedMs { get; init; }
}
