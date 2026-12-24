using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;

namespace Elf;

// Read-only local path/hash helpers. Historical general three-file repair
// is disabled in the combined candidate; only the isolated signed NPK chain
// can exercise a new-copy transaction under synthetic tests.
internal static class VerifiedRepair
{
    internal sealed record Result(int FilesCopied, int Restored, string Output);
    static readonly StringComparison I = StringComparison.OrdinalIgnoreCase;
    internal static string FullLocal(string path)
    {
        if (string.IsNullOrWhiteSpace(path) || !Path.IsPathFullyQualified(path) || path.StartsWith(@"\\"))
            throw new ArgumentException("必须选择本地磁盘的绝对目录。");
        string full = Path.TrimEndingDirectorySeparator(Path.GetFullPath(path));
        var root = Path.GetPathRoot(full) ?? throw new ArgumentException("无法识别磁盘。");
        if (new DriveInfo(root).DriveType != DriveType.Fixed || string.Equals(full,root,I))
            throw new ArgumentException("只允许本地固定磁盘上的非根目录。");
        for (var d = new DirectoryInfo(full); d != null; d = d.Parent) {
            if ((File.Exists(d.FullName) || Directory.Exists(d.FullName)) &&
                (File.GetAttributes(d.FullName) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("目录包含链接，未写入。");
        }
        return full;
    }
    static bool Inside(string x,string y) => x.Equals(y,I) || x.StartsWith(y+Path.DirectorySeparatorChar,I);
    internal static void NoLink(string path) {
        if ((File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0)
            throw new IOException("发现链接，已停止复制，不跟随链接。");
    }
    internal static bool Match(string file,long len,string hash) {
        if (!File.Exists(file)) return false;
        NoLink(file);
        using var stream = new FileStream(file,FileMode.Open,FileAccess.Read,FileShare.Read,1<<20,FileOptions.SequentialScan);
        return stream.Length == len && Convert.ToHexString(SHA256.HashData(stream)).Equals(hash,StringComparison.OrdinalIgnoreCase);
    }
    internal static Result Create(string current,string trusted,string destination)
        =>throw CandidateUpdatePolicy.Disabled();
    internal static Result Create(string current,string trusted,string destination,
        IReadOnlyList<(string Name,long Length,string Sha256)> pins,bool patch=false,
        PatchReceipt? receipt=null,Action? validateBeforePublish=null)
        =>throw CandidateUpdatePolicy.Disabled();
}
