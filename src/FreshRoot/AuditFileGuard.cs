using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace AuditV4;

// Independent fixed local audit journal reader. Windows only until real
// Ubuntu owner/descriptor/permission verification. No arbitrary read paths.
internal static class AuditFileGuard
{
    private const string Journal="moderation-audit.jsonl";
    private static readonly UTF8Encoding StrictUtf8=new(false,true);
    private static bool Same(string? a,string? b)=>string.Equals(a,b,StringComparison.OrdinalIgnoreCase);
    private static void DirectoryChain(string path){for(DirectoryInfo? d=new(path);d!=null;d=d.Parent){d.Refresh();if(!d.Exists||(d.Attributes&FileAttributes.ReparsePoint)!=0||d.LinkTarget!=null)throw new InvalidDataException();}}
    private static void PrivateAcl(FileSystemSecurity acl){var sid=WindowsIdentity.GetCurrent().User?.Value??throw new UnauthorizedAccessException();var allow=new HashSet<string>(StringComparer.Ordinal){sid,"S-1-5-18","S-1-5-32-544"};
        if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||!allow.Contains(owner.Value))throw new UnauthorizedAccessException();
        foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier)))if(rule.AccessControlType==AccessControlType.Allow&&(rule.PropagationFlags&PropagationFlags.InheritOnly)==0&&(rule.IdentityReference is not SecurityIdentifier who||!allow.Contains(who.Value)))throw new UnauthorizedAccessException();}
    private static void PrivateDirectory(string path){DirectoryChain(path);PrivateAcl(new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner));}
    private static void PrivateFile(string path){var f=new FileInfo(path);f.Refresh();if(!f.Exists||(f.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||f.LinkTarget!=null)throw new InvalidDataException();PrivateAcl(f.GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner));}
    private static (long Length,uint Volume,ulong Id) HandleInfo(SafeFileHandle h,string path){if(!GetFileInformationByHandle(h,out var info)||(info.Attributes&0x410)!=0||info.Links!=1)throw new InvalidDataException();
        var b=new StringBuilder(32768);uint n=GetFinalPathNameByHandleW(h,b,(uint)b.Capacity,0);if(n==0||n>=b.Capacity)throw new InvalidDataException();string resolved=b.ToString();if(resolved.StartsWith(@"\\?\",StringComparison.Ordinal))resolved=resolved[4..];if(!Same(resolved,path))throw new InvalidDataException();
        return(checked((long)(((ulong)info.SizeHigh<<32)|info.SizeLow)),info.Volume,((ulong)info.IndexHigh<<32)|info.IndexLow);}
    private static SafeFileHandle Open(string path,bool data){var h=CreateFileW(path,data?0x80000000u:0x80u,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);if(h.IsInvalid){h.Dispose();throw new IOException();}return h;}
    internal static AuditSample Read(string trustedLogDir){
        if(!OperatingSystem.IsWindows())return AuditContract.Block("disconnect","journal-platform-unverified");
        try{
            if(!Path.IsPathFullyQualified(trustedLogDir)||trustedLogDir.StartsWith(@"\\",StringComparison.Ordinal)||trustedLogDir.StartsWith("//",StringComparison.Ordinal)||trustedLogDir.Split('\\','/').Any(x=>x is "." or ".."))throw new InvalidDataException();
            string dir=Path.TrimEndingDirectorySeparator(Path.GetFullPath(trustedLogDir));if(Same(dir,Path.GetPathRoot(dir))||new DriveInfo(Path.GetPathRoot(dir)!).DriveType!=DriveType.Fixed)throw new InvalidDataException();
            PrivateDirectory(dir);string path=Path.Combine(dir,Journal);
            if(!File.Exists(path))return AuditContract.Block("disconnect","journal-missing");
            PrivateFile(path);using var h=Open(path,true);var before=HandleInfo(h,path);PrivateDirectory(dir);PrivateFile(path);if(HandleInfo(h,path)!=before)throw new InvalidDataException();if(before.Length>AuditContract.MaxJournalBytes)return AuditContract.Block("disconnect","journal-too-large");
            byte[] raw=new byte[(int)before.Length];using(var stream=new FileStream(h,FileAccess.Read)){stream.ReadExactly(raw);if(stream.ReadByte()!=-1||HandleInfo(h,path)!=before)throw new InvalidDataException();
                PrivateDirectory(dir);PrivateFile(path);using var after=Open(path,false);if(HandleInfo(after,path)!=before)throw new InvalidDataException();}
            return Parse(raw);
        }catch(Exception ex) when(ex is IOException or UnauthorizedAccessException or InvalidDataException or ArgumentException or NotSupportedException or System.Security.SecurityException or OverflowException or EntryPointNotFoundException or DllNotFoundException){return AuditContract.Block("disconnect","journal-unsafe");}
    }
    internal static AuditSample Parse(byte[] raw){try{
        if(raw.Length>AuditContract.MaxJournalBytes)return AuditContract.Block("disconnect","journal-too-large");var now=DateTimeOffset.UtcNow;var rows=new List<AuditEntry>();
        if(raw.Length==0)return AuditContract.Finish("disconnect",now,rows);if(raw[^1]!=(byte)'\n')throw new InvalidDataException();
        int start=0;for(int i=0;i<raw.Length;i++)if(raw[i]==(byte)'\n'){
            int len=i-start;if(len<=0||len>AuditContract.MaxJournalLineBytes)throw new InvalidDataException();
            string line=StrictUtf8.GetString(raw,start,len);start=i+1;
            using var doc=JsonDocument.Parse(line,new JsonDocumentOptions{MaxDepth=4});var e=doc.RootElement;
            if(!AuditContract.Exact(e,"at","authority","action","characterId","accountId","revision","reason")||e.GetProperty("authority").GetString()!="local-owner-management"||e.GetProperty("action").GetString()!="disconnect-requested"||e.GetProperty("characterId").GetInt32()<=0)throw new InvalidDataException();
            var acct=e.GetProperty("accountId").GetString();var reason=e.GetProperty("reason").GetString();var rev=e.GetProperty("revision").GetString();var at=e.GetProperty("at").GetDateTimeOffset();
            if(string.IsNullOrWhiteSpace(acct)||acct.Length>128||acct.Any(char.IsControl)||string.IsNullOrWhiteSpace(reason)||reason.Length>120||reason.Any(char.IsControl)||!Guid.TryParseExact(rev,"N",out var g)||g==Guid.Empty||!AuditContract.Utc(at)||at>now)throw new InvalidDataException();
            rows.Add(AuditContract.Disconnect(at));
        }
        return AuditContract.Finish("disconnect",now,rows.OrderByDescending(x=>x.AtUtc));
    }catch(Exception ex) when(ex is JsonException or InvalidDataException or InvalidOperationException or ArgumentException or FormatException or OverflowException){return AuditContract.Block("disconnect","journal-malformed");}}
    [StructLayout(LayoutKind.Sequential)]private struct Info{public uint Attributes;public System.Runtime.InteropServices.ComTypes.FILETIME Creation,Access,Write;public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;}
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern SafeFileHandle CreateFileW(string name,uint access,uint share,IntPtr attrs,uint disp,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)][return:MarshalAs(UnmanagedType.Bool)]private static extern bool GetFileInformationByHandle(SafeFileHandle h,out Info info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]private static extern uint GetFinalPathNameByHandleW(SafeFileHandle h,StringBuilder path,uint cap,uint flags);
}
