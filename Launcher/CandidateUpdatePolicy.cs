using System;

namespace Elf;

// Combined preview: normal approved production signing keys and independent
// authenticated monotonic witness are NOT provisioned. Never expose unsigned,
// legacy three-file or mixed update writing to a normal user entry point.
internal static class CandidateUpdatePolicy
{
    internal const string DisabledMessage="旧三文件和混合补丁修复已禁用；仅待合法发行签名、独立可信持久见证后开放NPK独立副本。当前只提供只读校验/预检，不修改客户端。";
    internal const int Blocked=5;
    internal static InvalidOperationException Disabled()=>new(DisabledMessage);
    internal static int? BlockedCommandExit(string[] args)
    {
        if(args.Length==0)return null;
        int required=args[0].ToLowerInvariant() switch{
            "--repair-client-copy"=>4,
            "--inspect-local-patch"=>3,
            "--apply-local-patch"=>4,
            "--repair-npk-copy"=>4,
            _=>0
        };
        return required==0?null:args.Length==required?Blocked:4;
    }
    internal static bool TryBlockedCommand(string[] args,out int exit)
    {
        var blocked=BlockedCommandExit(args);
        exit=blocked??0;
        if(blocked==null)return false;
        if(exit==Blocked)Console.Error.WriteLine(DisabledMessage);
        return true;
    }
}
