using System;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;
using Microsoft.Win32.SafeHandles;

namespace Elf;

// No free-form diagnostic strings. No paths, arguments, account, MAC, password,
// ticket, response body, or exception message enter these records.
internal enum LaunchMark
{
    LoginRequested,AuthenticationRejected,AuthenticationVerified,LocalConfigResolving,LocalConfigReady,
    LocalConfigFailed,ProcessStartAttempt,ProcessStartInvalidOperation,ProcessStartUnexpectedFailure,
    AliveAfterInitialProbe,ObservationFailed
}
internal sealed class LaunchDiagnostics : IDisposable
{
    readonly FileStream stream;
    int sequence;
    readonly string path;
    bool failed;
    LaunchDiagnostics(FileStream stream,string path){this.stream=stream;this.path=path;}
    internal string FixtureLogPath=>path; // used only for reading synthetic test output
    static readonly StringComparison I=StringComparison.OrdinalIgnoreCase;
    static readonly JsonSerializerOptions Json=new(){PropertyNamingPolicy=JsonNamingPolicy.CamelCase};
    sealed record Entry(int Sequence,DateTimeOffset Utc,string Stage,int? NativeErrorCode,int? Pid,int? ExitCode);

    [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true,EntryPoint="GetFinalPathNameByHandleW")]
    static extern uint FinalPath(SafeFileHandle file,StringBuilder value,uint length,uint flags);

    static bool OrdinaryFile(string path)
    {
        if(!File.Exists(path))return false;
        var a=File.GetAttributes(path);
        return (a&(FileAttributes.ReparsePoint|FileAttributes.Device|FileAttributes.Directory))==0;
    }
    static string? CandidateRoot(string launcherDir)
    {
        // Candidate packaging has these exact sibling directories and entry.
        // No ordinary profile, arbitrary env directory or real client logs.
        try{
            string folder=VerifiedRepair.FullLocal(launcherDir);
            if(!Directory.Exists(folder)||!Path.GetFileName(folder).Equals("launcher",I))return null;
            string root=VerifiedRepair.FullLocal(Path.GetDirectoryName(folder)!);
            var server=VerifiedRepair.FullLocal(Path.Combine(root,"server-data"));
            if(!Directory.Exists(server)||!OrdinaryFile(Path.Combine(root,"Start-Local-Launcher.ps1")))return null;
            return root;
        }catch{return null;}
    }
    internal static bool HasCandidateScript(string launcherDir)=>CandidateRoot(launcherDir)!=null;
    internal static LaunchDiagnostics? TryCurrent()
    {
        try{return TryOpen(AppContext.BaseDirectory,Environment.GetEnvironmentVariable("ELF_LAUNCHER_PROFILE_DIR"),
            Environment.GetEnvironmentVariable("ELF_LOCAL_SERVER_ROOT"));}
        catch{return null;}
    }

    internal static LaunchDiagnostics? TryOpen(string launcherDir,string? configuredProfile,string? configuredServer)
    {
        FileStream? output=null;
        try{
            var candidate=CandidateRoot(launcherDir);
            if(candidate==null||string.IsNullOrWhiteSpace(configuredProfile)||string.IsNullOrWhiteSpace(configuredServer))return null;
            var profile=VerifiedRepair.FullLocal(configuredProfile);
            var server=VerifiedRepair.FullLocal(configuredServer);
            if(!profile.Equals(Path.Combine(candidate,"local-test-profile"),I)||
                !server.Equals(Path.Combine(candidate,"server-data"),I))return null;
            // Create only the exact isolated profile leaf of this packaged
            // candidate, including first use. Do not touch the normal profile.
            _=VerifiedRepair.FullLocal(candidate);
            if(File.Exists(profile))return null;
            Directory.CreateDirectory(profile);
            _=VerifiedRepair.FullLocal(profile);
            var path=Path.Combine(profile,"launch-diag-"+Guid.NewGuid().ToString("N")+".jsonl");
            // CreateNew only; never append to or truncate an existing path.
            output=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.Read);
            var actual=new StringBuilder(32768);
            uint size=FinalPath(output.SafeFileHandle,actual,(uint)actual.Capacity,0);
            string resolved=actual.ToString();
            if(size==0||size>=actual.Capacity||!resolved.StartsWith(@"\\?\",StringComparison.Ordinal)||
                !Path.GetFullPath(resolved[4..]).Equals(path,I))
                throw new IOException("Diagnostic output path mismatch.");
            var journal=new LaunchDiagnostics(output,path);output=null;return journal;
        }catch{return null;}
        finally{try{output?.Dispose();}catch{/* reporting must not prevent login */}}
    }

    void Emit(string fixedStage,int? nativeError=null,int? pid=null,int? exitCode=null)
    {
        if(failed)return;
        try{
            var bytes=JsonSerializer.SerializeToUtf8Bytes(new Entry(++sequence,DateTimeOffset.UtcNow,fixedStage,nativeError,pid,exitCode),Json);
            stream.Write(bytes);stream.WriteByte((byte)'\n');stream.Flush();
        }catch{failed=true;} // best-effort only; never affect normal login
    }
    internal void Mark(LaunchMark stage)
    {
        if(Enum.IsDefined(stage))Emit(stage.ToString());
    }
    internal void Win32Error(int code)=>Emit("ProcessStartWin32Error",nativeError:code);
    internal void Started(int pid){if(pid>0)Emit("ProcessStarted",pid:pid);}
    internal void Exited(int code)=>Emit("ExitWithinInitialProbe",exitCode:code);
    public void Dispose(){try{stream.Dispose();}catch{/* best-effort diagnostics */}}
}
