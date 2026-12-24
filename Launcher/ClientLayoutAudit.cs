using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Elf;

// This is an independent, read-only layout pin, not asset/patch/repair
// authority or a publisher signature. Nothing in this preflight launches a
// game, writes a client, parses protection configuration, or grants access.
internal sealed record ClientLayoutPin(string Label,string ManifestSha256);
internal sealed record LayoutFileSpec(string Path,long? Length=null,string? Sha256=null);
internal sealed record ClientLayoutManifest(int Format,string Release,string ConfigPath,LayoutFileSpec[] Files);
internal sealed record LayoutObservation(string Path,string State,bool SizeChecked=false,bool Sha256Checked=false);
internal sealed record ClientLayoutReport(string Status,string ConfigState,string? ConfigRelativePath,string IssuerState,
    string? Release,string? ManifestSha256,bool RootLevelLauncherPlacement,int RequiredFiles,int RequiredPresent,int ManifestFiles,
    int ManifestMatched,int SizesChecked,int Sha256Checked,LayoutObservation[] Issues)
{
    public bool WholeClientVerified=>false;
    public bool PlayabilityVerified=>false;
    public string Coverage=>"documented-2.0-launcher-layout-and-explicit-normal-entry-files-only";
    public bool AllListedFilesShaChecked=>ManifestFiles>0&&ManifestMatched==ManifestFiles&&Sha256Checked==ManifestFiles;
    public int ExitCode=>Status switch{
        "layout-matches-pinned-manifest"=>0,
        "issuer-unknown"=>5,
        "required-missing"=>6,
        "config-invalid"=>7,
        "listed-files-mismatch"=>8,
        _=>4
    };
}
internal static class ClientLayoutAudit
{
    internal const string ManifestFile="client-layout-v4.json";
    internal const string LauncherFolder="2.0登录器";
    internal const string NestedConfig=LauncherFolder+"/Config/launcher.json";
    internal const string DirectConfig=LauncherFolder+"/launcher.json";
    const int MaxMetadata=65536,MaxFiles=32;
    const long MaxHashFile=8L*1024*1024*1024;
    static readonly StringComparison I=StringComparison.OrdinalIgnoreCase;
    static readonly string[] Required=["DNF.exe",LauncherFolder+"/dnf_launcher.exe",
        LauncherFolder+"/DnfBridge.exe",LauncherFolder+"/DnfBridge.dll"];
    static readonly HashSet<string> Allowed=new(Required.Concat([
        LauncherFolder+"/DnfBridge.deps.json",LauncherFolder+"/DnfBridge.runtimeconfig.json",
        LauncherFolder+"/flutter_windows.dll",LauncherFolder+"/hostfxr.dll",LauncherFolder+"/hostpolicy.dll",
        LauncherFolder+"/coreclr.dll",LauncherFolder+"/data/icudtl.dat",LauncherFolder+"/data/app.so"
    ]),StringComparer.Ordinal);
    static readonly JsonSerializerOptions Strict=new(){PropertyNameCaseInsensitive=true,
        UnmappedMemberHandling=JsonUnmappedMemberHandling.Disallow,RespectRequiredConstructorParameters=true,MaxDepth=5};

    internal static bool ValidPin(ClientLayoutPin? pin)=>pin!=null&&LauncherCatalog.Plain(pin.Label,48)&&
        pin.Label.Length>0&&TrustedPatch.IsHash(pin.ManifestSha256);
    static string Relative(string allowed)=>allowed.Replace('/',Path.DirectorySeparatorChar);
    static bool ConfigPathAllowed(string? path)=>path is NestedConfig or DirectConfig;

    static LayoutObservation Observe(string root,LayoutFileSpec item)
    {
        try{
            // Open regular file safely; presence/length-only doesn't read bytes.
            using var f=ClientAssetAudit.OpenBoundedFile(root,Relative(item.Path));
            bool sized=item.Length.HasValue;
            if(sized&&f.Length!=item.Length)return new(item.Path,"size-mismatch",true);
            if(item.Sha256!=null){
                if(f.Length>MaxHashFile)return new(item.Path,"hash-size-limit",sized);
                bool match=Convert.ToHexString(SHA256.HashData(f)).Equals(item.Sha256,I);
                if(!match)return new(item.Path,"sha256-mismatch",sized,true);
                return new(item.Path,"match",sized,true);
            }
            return new(item.Path,"match",sized);
        }catch(FileNotFoundException){return new(item.Path,"missing");}
        catch(DirectoryNotFoundException){return new(item.Path,"missing");}
        catch(Exception e) when(e is IOException or UnauthorizedAccessException or ArgumentException){
            return new(item.Path,"unsafe-or-unreadable");
        }
    }

    static string Config(string root,string selected)
    {
        try{
            using var fs=ClientAssetAudit.OpenBoundedFile(root,Relative(selected));
            if(fs.Length<2||fs.Length>MaxMetadata)return "invalid-config-json";
            byte[] bytes=new byte[(int)fs.Length];fs.ReadExactly(bytes);
            int start=bytes.AsSpan().StartsWith(new byte[]{0xEF,0xBB,0xBF})?3:0;
            _=new UTF8Encoding(false,true).GetCharCount(bytes.AsSpan(start));
            using var doc=JsonDocument.Parse(bytes.AsMemory(start),new JsonDocumentOptions{MaxDepth=12});
            if(doc.RootElement.ValueKind!=JsonValueKind.Object)return "invalid-config-json";
            // Only extract clientDirectory. Never expose other fields or the
            // actual path value (possibly user/private) in stdout/report.
            var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach(var prop in doc.RootElement.EnumerateObject())
                if(!keys.Add(prop.Name))return "invalid-config-json";
            if(!doc.RootElement.TryGetProperty("clientDirectory",out var field))return "missing-client-directory";
            if(field.ValueKind!=JsonValueKind.String)return "invalid-client-directory";
            string? value=field.GetString();
            if(string.IsNullOrWhiteSpace(value)||value.Length>1024||value.Trim()!=value||
                value.Any(c=>char.IsControl(c)||char.IsSurrogate(c)||
                    char.GetUnicodeCategory(c)==System.Globalization.UnicodeCategory.Format))return "invalid-client-directory";
            string normalized;
            if(value is ".." or "../" or @"..\"){
                // Original author arrangement: launcher is a child directory,
                // and original observed 2.0 setting is '..' from that launcher.
                normalized=Path.GetFullPath(value,Path.Combine(root,LauncherFolder));
            }else if(Path.IsPathFullyQualified(value)&&value.Length>=3&&char.IsAsciiLetter(value[0])&&
                value[1]==':'&&value[2] is '\\' or '/'&&!value.StartsWith(@"\\",StringComparison.Ordinal)){
                // Do not collapse ambiguous absolute dot segments or ADS:
                // a lexical alias is not the normal installed client path.
                if(value[3..].Split('\\','/').Any(part=>part is "." or ".."||part.Contains(':')||
                    part.EndsWith('.')||part.EndsWith(' ')))return "invalid-client-directory";
                // Lexical comparison first; never inspect source outside the
                // selected root, even when the config points somewhere else.
                normalized=Path.GetFullPath(value);
            }else return "invalid-client-directory";
            return Path.TrimEndingDirectorySeparator(normalized).Equals(root,I)?"matches-selected-root":"client-directory-mismatch";
        }catch(JsonException){return "invalid-config-json";}
        catch(DecoderFallbackException){return "invalid-config-json";}
        catch(InvalidOperationException){return "invalid-config-json";}
        catch(ArgumentException){return "invalid-client-directory";}
        catch(FileNotFoundException){return "missing-config";}
        catch(DirectoryNotFoundException){return "missing-config";}
        catch(Exception e) when(e is IOException or UnauthorizedAccessException){return "unsafe-or-unreadable-config";}
    }

    static (ClientLayoutManifest Spec,string Sha) ReadManifest(string root,string media,ClientLayoutPin pin)
    {
        if(!ValidPin(pin))throw new InvalidDataException("Invalid independent layout pin.");
        media=ClientAssetAudit.Root(media);
        if(ClientAssetAudit.Inside(root,media)||ClientAssetAudit.Inside(media,root))
            throw new InvalidDataException("Client and issuer media must be independent.");
        byte[] bytes;
        using(var f=ClientAssetAudit.OpenBoundedFile(media,ManifestFile)){
            if(f.Length<2||f.Length>MaxMetadata)throw new InvalidDataException("Layout manifest size invalid.");
            bytes=new byte[(int)f.Length];f.ReadExactly(bytes);
        }
        var sha=Convert.ToHexString(SHA256.HashData(bytes));
        if(!sha.Equals(pin.ManifestSha256,I))throw new InvalidDataException("Layout manifest differs from independent fixed pin.");
        using(var doc=JsonDocument.Parse(bytes,new JsonDocumentOptions{MaxDepth=5}))
            ClientAssetAudit.NoDuplicateKeys(doc.RootElement);
        var spec=JsonSerializer.Deserialize<ClientLayoutManifest>(bytes,Strict);
        if(spec==null||spec.Format!=1||!string.Equals(spec.Release,pin.Label,StringComparison.Ordinal)||
            !ConfigPathAllowed(spec.ConfigPath)||spec.Files is not {Length:>0 and <=MaxFiles})
            throw new InvalidDataException("Invalid layout manifest.");
        var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        // Check the ENTIRE fixed allowlist and optional metadata before any
        // manifest-listed file is opened. No protected file, arbitrary path,
        // launcher config hash, NPK asset or nested user data is accepted.
        foreach(var f in spec.Files){
            if(f==null||f.Path==null||!Allowed.Contains(f.Path)||!names.Add(f.Path)||
                (f.Length is long n&&(n<0||n>MaxHashFile))||
                (f.Sha256!=null&&!TrustedPatch.IsHash(f.Sha256)))
                throw new InvalidDataException("Invalid/duplicate/unauthorized normal entry in layout manifest.");
        }
        if(Required.Any(x=>!names.Contains(x)))throw new InvalidDataException("Layout manifest omits a required normal entry.");
        return (spec,sha);
    }

    internal static ClientLayoutReport Inspect(string selectedClient,string? issuerMedia=null,ClientLayoutPin? pin=null)
    {
        string root=ClientAssetAudit.Root(selectedClient);
        var required=Required.Select(x=>Observe(root,new(x))).ToArray();
        var issues=required.Where(r=>r.State!="match").ToList();
        int present=required.Count(x=>x.State=="match");
        // Record root-level placement only as a hint, not as a substitute for
        // the documented child-layout or authorization to relocate anything.
        bool rootPlacement=Observe(root,new("dnf_launcher.exe")).State=="match"&&
            Observe(root,new("DnfBridge.exe")).State=="match";
        var configs=new[]{Observe(root,new(NestedConfig)),Observe(root,new(DirectConfig))};
        string? used=null;string configState;
        if(configs.Any(x=>x.State=="unsafe-or-unreadable"))configState="unsafe-or-unreadable-config";
        else if(configs.All(x=>x.State=="missing"))configState="missing-config";
        else if(configs.All(x=>x.State=="match"))configState="ambiguous-config";
        else{
            used=configs.Single(x=>x.State=="match").Path;
            configState=Config(root,used);
        }
        if(configState!="matches-selected-root")
            issues.Add(new(used??LauncherFolder+"/[launcher.json]",configState));

        string issuerState=pin==null?"no-layout-authority":issuerMedia==null?"missing-issuer-media":"pending";
        string? release=null,manifestSha=null;int count=0,matched=0,sized=0,hashed=0;bool configMismatch=false;
        if(pin!=null&&issuerMedia!=null){
            try{
                var (spec,sha)=ReadManifest(root,issuerMedia,pin);
                issuerState="manifest-pin-matched";release=spec.Release;manifestSha=sha;count=spec.Files.Length;
                configMismatch=used!=null&&!used.Equals(spec.ConfigPath,StringComparison.Ordinal);
                if(configMismatch)issues.Add(new(spec.ConfigPath,"manifest-config-layout-mismatch"));
                var listed=spec.Files.Select(f=>Observe(root,f)).ToArray();
                matched=listed.Count(x=>x.State=="match");sized=listed.Count(x=>x.SizeChecked);hashed=listed.Count(x=>x.Sha256Checked);
                foreach(var issue in listed.Where(x=>x.State!="match"))
                    if(!issues.Any(x=>x.Path==issue.Path&&x.State==issue.State))issues.Add(issue);
            }catch(Exception e) when(e is IOException or InvalidDataException or UnauthorizedAccessException or JsonException or ArgumentException){
                issuerState="manifest-rejected";issues.Add(new(ManifestFile,"manifest-rejected"));
            }
        }
        string status=
            required.Any(x=>x.State=="unsafe-or-unreadable")||configState=="unsafe-or-unreadable-config"?"unsafe-layout":
            present!=required.Length||configState=="missing-config"?"required-missing":
            configState!="matches-selected-root"?"config-invalid":
            issuerState=="manifest-rejected"?"manifest-rejected":
            issuerState!="manifest-pin-matched"?"issuer-unknown":
            matched!=count||configMismatch?"listed-files-mismatch":"layout-matches-pinned-manifest";
        return new(status,configState,used,issuerState,release,manifestSha,rootPlacement,Required.Length,present,count,matched,sized,hashed,issues.ToArray());
    }
}
