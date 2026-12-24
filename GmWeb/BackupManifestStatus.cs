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

namespace Elf.GmWeb.BackupStatus;

// Published metadata only. Never open a backup with data-read access, hash it,
// execute PostgreSQL utilities, or expose a folder/file name or arbitrary field.
internal static class BackupManifestStatus
{
    internal const int MaxEntries=128;
    internal const int MaxManifestBytes=16384;
    private const string Format="freshroot-pg-backup-v1";
    private const string Archive="save.pgdump";
    private const string Manifest="manifest.json";
    internal sealed record Row(DateTimeOffset Utc,long DeclaredBytes,long? ArchiveBytes,string State);
    internal sealed record Report(bool Configured,bool Available,bool Truncated,int Inspected,int InvalidOrIncomplete,int Ignored,Row[] Records);

    internal static Report Scan(string? configuredRoot)
    {
        if(string.IsNullOrWhiteSpace(configuredRoot))return new(false,false,false,0,0,0,Array.Empty<Row>());
        try{
            string root=ValidatedRoot(configuredRoot);
            var rows=new List<Row>();int scanned=0,invalid=0,ignored=0;bool more=false;
            foreach(string entry in Directory.EnumerateFileSystemEntries(root)){
                if(scanned>=MaxEntries){more=true;break;}
                scanned++;
                try{
                    // Direct descendants only; no manifest-provided path ever participates.
                    string full=Path.GetFullPath(entry);
                    if(!Same(Path.GetDirectoryName(full),root))throw new InvalidDataException();
                    var attributes=File.GetAttributes(full);
                    if((attributes&FileAttributes.ReparsePoint)!=0){invalid++;continue;}
                    if((attributes&FileAttributes.Directory)==0){ignored++;continue;}
                    EnsureDirectoryChain(full);
                    EnsurePrivateDirectory(full);
                    var row=ReadPublished(full);
                    rows.Add(row);
                    if(row.State!="metadata-length-match")invalid++;
                }catch(Exception ex) when(IsExpected(ex)){invalid++;}
            }
            EnsureDirectoryChain(root);EnsurePrivateDirectory(root);
            // A bounded partial enumeration is not a guarantee these are the newest overall.
            return new(true,true,more,scanned,invalid,ignored,rows.OrderByDescending(x=>x.Utc).ToArray());
        }catch(Exception ex) when(IsExpected(ex)){
            // Do not return exception text or paths.
            return new(true,false,false,0,0,0,Array.Empty<Row>());
        }
    }

    private static bool IsExpected(Exception ex)=>ex is IOException or InvalidDataException or UnauthorizedAccessException or ArgumentException
        or NotSupportedException or InvalidOperationException or JsonException or System.Security.SecurityException
        or DllNotFoundException or EntryPointNotFoundException or OverflowException or FormatException;
    private static bool Same(string? a,string? b)=>string.Equals(a,b,OperatingSystem.IsWindows()?StringComparison.OrdinalIgnoreCase:StringComparison.Ordinal);
    private static string ValidatedRoot(string raw)
    {
        if(!Path.IsPathFullyQualified(raw))throw new InvalidDataException();
        if(raw.Split(new[]{Path.DirectorySeparatorChar,Path.AltDirectorySeparatorChar},StringSplitOptions.None)
            .Any(x=>x==".."||x=="."))throw new InvalidDataException();
        if(OperatingSystem.IsWindows() && (raw.StartsWith(@"\\",StringComparison.Ordinal)||raw.StartsWith("//",StringComparison.Ordinal)))
            throw new InvalidDataException();
        string root=Path.TrimEndingDirectorySeparator(Path.GetFullPath(raw));
        if(Same(root,Path.GetPathRoot(root)))throw new InvalidDataException();
        if(OperatingSystem.IsWindows()){
            if(new DriveInfo(Path.GetPathRoot(root)!).DriveType!=DriveType.Fixed)throw new InvalidDataException();
        }else if(OperatingSystem.IsLinux()){
            // Reject known network mounts. Local-private ownership is still a deployment prerequisite.
            var drive=DriveInfo.GetDrives().Where(d=>Same(root,Path.TrimEndingDirectorySeparator(d.RootDirectory.FullName)) ||
                root.StartsWith(d.RootDirectory.FullName.EndsWith("/")?d.RootDirectory.FullName:d.RootDirectory.FullName+"/",StringComparison.Ordinal))
                .OrderByDescending(d=>d.RootDirectory.FullName.Length).FirstOrDefault();
            if(drive==null||drive.DriveType==DriveType.Network)throw new InvalidDataException();
            var format=drive.DriveFormat.ToLowerInvariant();
            if(format.StartsWith("nfs")||format.StartsWith("cifs")||format.StartsWith("smb")||format.Contains("sshfs")||
                format=="9p"||format.StartsWith("fuse"))throw new InvalidDataException();
        }else throw new PlatformNotSupportedException();
        EnsureDirectoryChain(root);EnsurePrivateDirectory(root);
        return root;
    }

    private static void EnsureDirectoryChain(string path)
    {
        for(DirectoryInfo? d=new(path);d!=null;d=d.Parent){
            d.Refresh();
            if(!d.Exists||(d.Attributes&FileAttributes.Directory)==0||(d.Attributes&FileAttributes.ReparsePoint)!=0||d.LinkTarget!=null)
                throw new InvalidDataException();
        }
    }

    private static void EnsurePrivateDirectory(string path)
    {
        if(OperatingSystem.IsLinux()){
            // Owner-only backing directory. Do not inspect/read actual file contents if shared.
            var mode=File.GetUnixFileMode(path);
            if((mode&(UnixFileMode.GroupRead|UnixFileMode.GroupWrite|UnixFileMode.GroupExecute|
                UnixFileMode.OtherRead|UnixFileMode.OtherWrite|UnixFileMode.OtherExecute))!=0)
                throw new UnauthorizedAccessException();
        }else if(OperatingSystem.IsWindows()){
            var current=WindowsIdentity.GetCurrent().User?.Value ?? throw new UnauthorizedAccessException();
            var acl=new DirectoryInfo(path).GetAccessControl(AccessControlSections.Access|AccessControlSections.Owner);
            var allowed=new HashSet<string>(StringComparer.Ordinal){current,"S-1-5-18","S-1-5-32-544"};
            if(acl.GetOwner(typeof(SecurityIdentifier)) is not SecurityIdentifier owner||!allowed.Contains(owner.Value))
                throw new UnauthorizedAccessException();
            foreach(FileSystemAccessRule rule in acl.GetAccessRules(true,true,typeof(SecurityIdentifier))){
                if(rule.AccessControlType!=AccessControlType.Allow|| (rule.PropagationFlags&PropagationFlags.InheritOnly)!=0)continue;
                if(rule.IdentityReference is not SecurityIdentifier sid||!allowed.Contains(sid.Value))
                    throw new UnauthorizedAccessException();
            }
        }else throw new PlatformNotSupportedException();
    }

    private static Row ReadPublished(string bundle)
    {
        string path=Path.Combine(bundle,Manifest);
        EnsureDirectoryChain(bundle);EnsurePrivateDirectory(bundle);
        var info=new FileInfo(path);info.Refresh();
        if(!info.Exists||(info.Attributes&FileAttributes.ReparsePoint)!=0||info.LinkTarget!=null)throw new InvalidDataException();
        // Open exactly the regular, singly-linked manifest, verify the handle
        // resolves to the expected path BEFORE any content read; raw archive not read.
        using var handle=OpenChecked(path,read:true,out long length);
        if(length<=0||length>MaxManifestBytes)throw new InvalidDataException();
        byte[] bytes=new byte[(int)length];
        using(var stream=new FileStream(handle,FileAccess.Read)){
            stream.ReadExactly(bytes);
            if(stream.ReadByte()!=-1||ReadHandleLength(handle,path)!=length)throw new InvalidDataException();
            EnsureDirectoryChain(bundle);EnsurePrivateDirectory(bundle);
            using var after=OpenChecked(path,read:false,out long afterLength);
            if(afterLength!=length||Identity(after)!=Identity(handle))throw new InvalidDataException();
        }
        using var json=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=4});
        var m=json.RootElement;
        var expected=new[]{"format","file","bytes","sha256","utc","pg_dump"};
        if(m.ValueKind!=JsonValueKind.Object)throw new InvalidDataException();
        var names=m.EnumerateObject().Select(p=>p.Name).ToArray();
        if(names.Length!=expected.Length||!new HashSet<string>(names,StringComparer.Ordinal).SetEquals(expected)||
            m.GetProperty("format").GetString()!=Format||m.GetProperty("file").GetString()!=Archive)throw new InvalidDataException();
        long declared=m.GetProperty("bytes").GetInt64();
        var digest=m.GetProperty("sha256").GetString();
        var version=m.GetProperty("pg_dump").GetString();
        var utc=m.GetProperty("utc").GetDateTimeOffset();
        if(declared<=0||digest==null||digest.Length!=64||!digest.All(Uri.IsHexDigit)||
            string.IsNullOrWhiteSpace(version)||version.Length>120||version.Any(char.IsControl)||utc.Offset!=TimeSpan.Zero)
            throw new InvalidDataException();

        // The archive is inspected via a metadata-only handle. Never read/open
        // the logical backup for data access. A length match does NOT validate SHA.
        long? actual=null;
        string status="archive-missing-or-unsafe";
        try{
            string archive=Path.Combine(bundle,Archive);
            using var meta=OpenChecked(archive,read:false,out long size);
            EnsureDirectoryChain(bundle);EnsurePrivateDirectory(bundle);
            actual=size;status=size==declared?"metadata-length-match":"length-mismatch";
        }catch(Exception ex) when(IsExpected(ex)){}
        return new(utc,declared,actual,status);
    }

    private static SafeFileHandle OpenChecked(string path,bool read,out long length)
    {
        var f=new FileInfo(path);f.Refresh();
        if(!f.Exists||(f.Attributes&(FileAttributes.Directory|FileAttributes.ReparsePoint))!=0||f.LinkTarget!=null)
            throw new InvalidDataException();
        SafeFileHandle h;
        if(OperatingSystem.IsWindows()){
            // FILE_READ_ATTRIBUTES vs GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING,
            // FILE_FLAG_OPEN_REPARSE_POINT (do not follow final reparse target).
            h=CreateFileW(path,read?0x80000000u:0x80u,1,IntPtr.Zero,3,0x00200000,IntPtr.Zero);
        }else if(OperatingSystem.IsLinux()){
            // Metadata O_PATH vs data O_RDONLY|O_NONBLOCK; O_NOFOLLOW|O_CLOEXEC.
            int fd=OpenUnix(path,(read?0x800:0x200000)|0x20000|0x80000);
            h=new SafeFileHandle(new IntPtr(fd),true);
        }else throw new PlatformNotSupportedException();
        try{
            if(h.IsInvalid)throw new IOException("Cannot inspect local file.");
            length=ReadHandleLength(h,path);
            return h;
        }catch{h.Dispose();throw;}
    }

    private static long ReadHandleLength(SafeFileHandle h,string expectedPath)
    {
        if(OperatingSystem.IsWindows()){
            if(!GetFileInformationByHandle(h,out var info)||(info.Attributes&0x410)!=0||info.Links!=1)
                throw new InvalidDataException();
            var path=new StringBuilder(32768);
            uint length=GetFinalPathNameByHandleW(h,path,(uint)path.Capacity,0);
            if(length==0||length>=path.Capacity)throw new InvalidDataException();
            string resolved=path.ToString();
            if(resolved.StartsWith(@"\\?\",StringComparison.Ordinal))resolved=resolved[4..];
            if(!Same(resolved,expectedPath))throw new InvalidDataException();
            return checked((long)(((ulong)info.SizeHigh<<32)|info.SizeLow));
        }
        var stat=ReadLinuxStat(h);
        var resolvedLink=File.ResolveLinkTarget("/proc/self/fd/"+h.DangerousGetHandle().ToInt32(),true);
        if(resolvedLink==null||!Same(resolvedLink.FullName,expectedPath))throw new InvalidDataException();
        return checked((long)stat.Size);
    }

    private static (ulong Volume,ulong Id) Identity(SafeFileHandle h)
    {
        if(OperatingSystem.IsWindows()){
            if(!GetFileInformationByHandle(h,out var info))throw new InvalidDataException();
            return(info.Volume,((ulong)info.IndexHigh<<32)|info.IndexLow);
        }
        var stat=ReadLinuxStat(h);
        return(((ulong)stat.DevMajor<<32)|stat.DevMinor,stat.Inode);
    }

    // statx is a stable kernel ABI (Linux-only; available on the Ubuntu target).
    private static LinuxStat ReadLinuxStat(SafeFileHandle h)
    {
        // AT_EMPTY_PATH and STATX_BASIC_STATS, no path traversal.
        if(Statx(h.DangerousGetHandle().ToInt32(),"",0x1000,0x7ff,out var stat)!=0||
            (stat.Mask&0x305)!=0x305||(stat.Mode&0xf000)!=0x8000||stat.Links!=1)
            throw new InvalidDataException();
        return stat;
    }

    [StructLayout(LayoutKind.Explicit,Size=256)]
    private struct LinuxStat
    {
        [FieldOffset(0)]public uint Mask;
        [FieldOffset(16)]public uint Links;
        [FieldOffset(28)]public ushort Mode;
        [FieldOffset(32)]public ulong Inode;
        [FieldOffset(40)]public ulong Size;
        [FieldOffset(136)]public uint DevMajor;
        [FieldOffset(140)]public uint DevMinor;
    }
    [StructLayout(LayoutKind.Sequential)]
    private struct WindowsInfo
    {
        public uint Attributes;
        public System.Runtime.InteropServices.ComTypes.FILETIME Creation,Access,Write;
        public uint Volume,SizeHigh,SizeLow,Links,IndexHigh,IndexLow;
    }
    [DllImport("libc",EntryPoint="open",SetLastError=true)]
    private static extern int OpenUnix([MarshalAs(UnmanagedType.LPUTF8Str)]string path,int flags);
    [DllImport("libc",EntryPoint="statx",SetLastError=true)]
    private static extern int Statx(int fd,[MarshalAs(UnmanagedType.LPUTF8Str)]string path,int flags,uint mask,out LinuxStat stats);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern SafeFileHandle CreateFileW(string path,uint access,uint share,IntPtr attributes,uint disposition,uint flags,IntPtr template);
    [DllImport("kernel32.dll",SetLastError=true)]
    [return:MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetFileInformationByHandle(SafeFileHandle handle,out WindowsInfo info);
    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
    private static extern uint GetFinalPathNameByHandleW(SafeFileHandle handle,StringBuilder path,uint capacity,uint flags);
}
