using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text.Json;

namespace Elf;

internal static class LaunchDiagnosticsChecks
{
    internal static int Run()
    {
        int checks=0;string? root=null;
        void Must(bool value,string name){if(!value)throw new InvalidOperationException("fixture assertion: "+name);checks++;}
        try{
            root=Directory.CreateTempSubdirectory("elf-launch-diag-fixture-").FullName;
            string launcher=Path.Combine(root,"launcher"),server=Path.Combine(root,"server-data"),
                profile=Path.Combine(root,"local-test-profile"),foreign=Path.Combine(root,"foreign");
            Directory.CreateDirectory(launcher);Directory.CreateDirectory(server);Directory.CreateDirectory(foreign);
            // Marker only; this fixture never executes a launch script or game.
            File.WriteAllText(Path.Combine(root,"Start-Local-Launcher.ps1"),"# synthetic marker");
            Must(LaunchDiagnostics.HasCandidateScript(launcher),"packaged candidate marker");
            Must(!LaunchDiagnostics.HasCandidateScript(foreign),"no normal app layout");
            Must(LaunchDiagnostics.TryOpen(launcher,null,server)==null,"profile env missing");
            Must(LaunchDiagnostics.TryOpen(launcher,profile,null)==null,"server env missing");
            Must(LaunchDiagnostics.TryOpen(launcher,foreign,server)==null,"foreign profile refused");
            Must(LaunchDiagnostics.TryOpen(launcher,profile,foreign)==null,"foreign server refused");
            Must(LaunchDiagnostics.TryOpen(foreign,profile,server)==null,"noncandidate launcher refused");
            Must(!Directory.Exists(profile)&&!Directory.EnumerateFileSystemEntries(foreign).Any(),"disabled path makes no files");
            File.WriteAllText(profile,"fixture collision");
            Must(LaunchDiagnostics.TryOpen(launcher,profile,server)==null&&File.ReadAllText(profile)=="fixture collision",
                "refuse existing non-directory profile without writing");
            File.Delete(profile);

            string first;
            int native=0;
            using(var journal=LaunchDiagnostics.TryOpen(launcher,profile,server)){
                Must(journal!=null,"create precise isolated profile");
                first=journal!.FixtureLogPath;
                journal.Mark(LaunchMark.LoginRequested);
                journal.Mark(LaunchMark.AuthenticationVerified);
                journal.Mark(LaunchMark.LocalConfigResolving);
                journal.Mark(LaunchMark.LocalConfigReady);
                journal.Mark(LaunchMark.ProcessStartAttempt);
                try{
                    // Deliberately absent synthetic path. No game file or process
                    // is involved. Capture the real OS error number, not message.
                    using var ignored=Process.Start(new ProcessStartInfo(Path.Combine(root,"fixture-absent.exe")){
                        UseShellExecute=false,CreateNoWindow=true});
                    throw new InvalidOperationException("absent fixture process unexpectedly started");
                }catch(Win32Exception ex){native=ex.NativeErrorCode;journal.Win32Error(native);}
            }
            Must(native>0,"actual missing harmless process NativeErrorCode");
            Must(File.Exists(first)&&Path.GetDirectoryName(first)==profile,"journal confined to isolated profile");
            JsonElement[] Read(string file)=>File.ReadLines(file).Select(line=>{
                using var doc=JsonDocument.Parse(line);
                return doc.RootElement.Clone();
            }).ToArray();
            var bad=Read(first);
            Must(bad.Length==6&&bad.Select(x=>x.GetProperty("stage").GetString()).SequenceEqual(new[]{
                "LoginRequested","AuthenticationVerified","LocalConfigResolving","LocalConfigReady","ProcessStartAttempt","ProcessStartWin32Error"}),
                "exact auth/config/start and real error sequence");
            Must(bad[^1].GetProperty("nativeErrorCode").GetInt32()==native,"numeric native error preserved");
            string second;int actualPid,actualExit;
            using(var journal=LaunchDiagnostics.TryOpen(launcher,profile,server)){
                Must(journal!=null,"new isolated attempt file");
                second=journal!.FixtureLogPath;
                Must(second!=first,"no append or truncation of prior evidence");
                journal.Mark(LaunchMark.LoginRequested);journal.Mark(LaunchMark.AuthenticationVerified);
                journal.Mark(LaunchMark.LocalConfigResolving);journal.Mark(LaunchMark.LocalConfigReady);
                journal.Mark(LaunchMark.ProcessStartAttempt);
                // Real normal Process.Start for benign, in-box shell exit
                // fixture only (no GUI, game, network, elevation or UAC).
                var info=new ProcessStartInfo(Path.Combine(Environment.SystemDirectory,"cmd.exe")){
                    UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=root};
                info.ArgumentList.Add("/d");info.ArgumentList.Add("/c");info.ArgumentList.Add("exit 37");
                using var proc=Process.Start(info)??throw new InvalidOperationException("fixture child did not start");
                actualPid=proc.Id;journal.Started(actualPid);
                Must(proc.WaitForExit(5000),"harmless fixture exits normally");
                actualExit=proc.ExitCode;journal.Exited(actualExit);
            }
            Must(actualPid>0&&actualExit==37,"real PID and exit code");
            var good=Read(second);
            Must(good.Length==7&&good[^2].GetProperty("stage").GetString()=="ProcessStarted"&&
                good[^1].GetProperty("stage").GetString()=="ExitWithinInitialProbe","normal creation and early-exit markers");
            Must(good[^2].GetProperty("pid").GetInt32()==actualPid&&good[^1].GetProperty("exitCode").GetInt32()==37,
                "actual observed process numbers in trace");
            Must(Read(first).Length==6,"second attempt not changing first file");
            string third;
            const string sentinel="fixture-only-sensitive-account-password-ticket-MAC-argument-data";
            using(var journal=LaunchDiagnostics.TryOpen(launcher,profile,server)){
                Must(journal!=null,"third attempt creates unique evidence");third=journal!.FixtureLogPath;
                journal.Mark(LaunchMark.LoginRequested);journal.Mark(LaunchMark.AuthenticationRejected);
                journal.Mark(LaunchMark.LocalConfigFailed);
                journal.Win32Error(new Win32Exception(740,sentinel).NativeErrorCode);
                journal.Mark(LaunchMark.ProcessStartInvalidOperation);
                journal.Mark(LaunchMark.ProcessStartUnexpectedFailure);
                journal.Mark(LaunchMark.AliveAfterInitialProbe);
                journal.Mark(LaunchMark.ObservationFailed);
                journal.Mark((LaunchMark)123456); // invalid enums cannot become arbitrary stages
            }
            var simulated=Read(third);
            Must(simulated.Length==8&&simulated.Any(x=>x.GetProperty("nativeErrorCode").ValueKind==JsonValueKind.Number&&
                x.GetProperty("nativeErrorCode").GetInt32()==740),"synthetic 740 and fixed additional stages");
            Must(!File.ReadAllText(third).Contains(sentinel,StringComparison.Ordinal),"no synthetic sensitive string in journal");
            var allowed=new HashSet<string>(["sequence","utc","stage","nativeErrorCode","pid","exitCode"],StringComparer.Ordinal);
            foreach(var rows in new[]{bad,good,simulated}){
                Must(rows.Select((x,i)=>x.GetProperty("sequence").GetInt32()==i+1).All(x=>x),"continuous attempt sequence");
                Must(rows.All(x=>x.EnumerateObject().Select(y=>y.Name).ToHashSet(StringComparer.Ordinal).SetEquals(allowed)),
                    "exact no-sensitive-field schema");
                Must(rows.All(x=>x.GetProperty("utc").TryGetDateTimeOffset(out _)),"UTC timestamps");
            }
            Must(Directory.GetFiles(profile).Length==3&&Directory.GetFiles(profile).All(f=>
                Path.GetFileName(f).StartsWith("launch-diag-",StringComparison.Ordinal)&&Path.GetExtension(f)==".jsonl"),"unique bounded files only");
            // Use the actual candidate layout detection, including direct exe
            // without inherited env, to select the correct 740 instructions.
            var candidate=GameLaunchFailure.Classify(new Win32Exception(740),LaunchDiagnostics.HasCandidateScript(launcher));
            Must(candidate.RequiresAdministrator&&candidate.ManualInstructions!=null&&
                candidate.ManualInstructions.Contains("Start-Local-Launcher.ps1",StringComparison.Ordinal)&&
                candidate.ManualInstructions.Contains("PowerShell",StringComparison.Ordinal)&&
                candidate.ManualInstructions.Contains("独立服务目录",StringComparison.Ordinal)&&
                candidate.ManualInstructions.Contains("自行确认",StringComparison.Ordinal),"candidate 740 preserves normal isolated script path");
            var ordinary=GameLaunchFailure.Classify(new Win32Exception(740));
            Must(ordinary.RequiresAdministrator&&ordinary.ManualInstructions!.Contains("DnfBridge.exe",StringComparison.Ordinal)&&
                !ordinary.ManualInstructions.Contains("Start-Local-Launcher.ps1",StringComparison.Ordinal),"ordinary distribution instructions unchanged");
            var other=GameLaunchFailure.Classify(new Win32Exception(5),true);
            Must(!other.RequiresAdministrator&&other.Detail.Contains("5",StringComparison.Ordinal)&&other.ManualInstructions==null,
                "other native error does not prompt elevation");
            Must(Directory.EnumerateFileSystemEntries(foreign).Count()==0,"foreign data untouched");
            Console.WriteLine($"PASS {checks} isolated launch diagnostic checks; one benign shell process and one missing synthetic executable; no game, network or elevation.");
            return 0;
        }catch(Exception e){Console.Error.WriteLine(e is InvalidOperationException?e.Message:"Launch diagnostics fixture failed: "+e.GetType().Name);return 1;}
        finally{
            // Delete only this nonce fixture under the verified temporary root.
            // No recursive removal of links or outside paths.
            if(root!=null)try{
                var actual=VerifiedRepair.FullLocal(root);
                var temp=Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath()));
                if(Path.GetDirectoryName(actual)?.Equals(temp,StringComparison.OrdinalIgnoreCase)==true&&
                    Path.GetFileName(actual).StartsWith("elf-launch-diag-fixture-",StringComparison.Ordinal)){
                    void Clean(string dir){
                        VerifiedRepair.NoLink(dir);
                        foreach(var file in Directory.GetFiles(dir)){VerifiedRepair.NoLink(file);File.Delete(file);}
                        foreach(var child in Directory.GetDirectories(dir)){VerifiedRepair.NoLink(child);Clean(child);}
                        Directory.Delete(dir,false);
                    }
                    Clean(actual);
                }
            }catch{/* fixture is retained if cleanup is unsafe */}
        }
    }
}
