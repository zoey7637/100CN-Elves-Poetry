using System;
using System.IO;
using System.Security.Cryptography;
using System.Collections.Generic;
namespace Elf;
internal static class ClientIntegrity
{
    // Profile of the clean, user-supplied V34.1.6.0 multi-volume package.
    internal static readonly (string Name, long Length, string Sha256)[] Profile = {
        ("DNF.exe",89288256L,"27414D0F3BD3F1071A41F0B217A666BB2950DE0B3C1956052705D3F9112C464B"),
        ("Script.pvf",304873973L,"BE452CBD18E1ECF6D86C333D8ADD3796CD9B3EB366C609B8672F3B1B9A71B32C"),
        ("sk.dat",1152L,"36D163EB364E08C5926A36AD8D90249B29A55E1A0517FD94773D0DCD52662256")
    };
    internal static (bool Ok, string Text) Check(string folder)
    {
        if (string.IsNullOrWhiteSpace(folder) || !Path.IsPathFullyQualified(folder) || !Directory.Exists(folder))
            return (false, "请选择实际存在的完整客户端目录。");
        var issues = new List<string>();
        foreach (var item in Profile) {
            var path=Path.Combine(folder,item.Name);
            try {
                var info=new FileInfo(path);
                if (!info.Exists) { issues.Add(item.Name+" 缺失"); continue; }
                if ((info.Attributes & FileAttributes.ReparsePoint)!=0) {issues.Add(item.Name+" 为链接，未检查");continue;}
                if (info.Length!=item.Length) {issues.Add(item.Name+" 大小不同");continue;}
                using var fs=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read,1<<20,FileOptions.SequentialScan);
                if (!Convert.ToHexString(SHA256.HashData(fs)).Equals(item.Sha256,StringComparison.Ordinal))
                    issues.Add(item.Name+" 内容不同");
            } catch(Exception e) when(e is IOException or UnauthorizedAccessException) {
                issues.Add(item.Name+" 无法读取");
            }
        }
        return issues.Count==0 ? (true,"DNF.exe、Script.pvf、sk.dat 与 V34.1.6.0 原包一致（仅校验这 3 项）。")
            : (false,string.Join("；",issues)+"。定制版也可能不同；未改动任何文件。");
    }
}
