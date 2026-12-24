using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using DnfLauncher;
using Microsoft.Win32;
namespace Elf;
internal record Profile(string Server,string Folder,string User);
public partial class MainWindow : Window
{
    [STAThread] public static int Main(string[] argv)
    {
        if(argv.Length>0 && CandidateUpdatePolicy.TryBlockedCommand(argv,out int blocked))return blocked;
        if(argv.Length>0 && argv[0]=="--fixture-checkpoint-worker") return PublisherCheckpointChecks.Worker(argv);
        if(argv.Length>0 && argv[0]=="--check-publisher-checkpoint") return argv.Length==1?PublisherCheckpointChecks.Run():4;
        if(argv.Length>0 && argv[0]=="--check-signed-npk-repair") return argv.Length==1?SignedNpkRepairChecks.Run():4;
        if(argv.Length>0 && argv[0]=="--check-publisher-signatures") return argv.Length==1?PublisherReleaseChecks.Run():4;
        // Separate issuer-pinned asset repair authority; never route through
        // the legacy three-file repair or general patch apply.
        if(argv.Length>0 && argv[0]=="--inspect-resource-repair"){
            if(argv.Length!=3)return 4;
            try{
                var pin=LauncherCatalog.Load(Path.Combine(AppContext.BaseDirectory,"launcher-v4.json")).Repair;
                if(pin==null)return 5;
                Console.WriteLine(JsonSerializer.Serialize(NpkResourceRepair.Inspect(argv[1],argv[2],pin)));
                return 0;
            }catch(Exception e){
                Console.Error.WriteLine(e is InvalidDataException?e.Message:"NPK修复未执行或未发布："+e.GetType().Name);
                return 4;
            }
        }
        if(argv.Length>0 && argv[0]=="--check-npk-repair")return argv.Length==1?NpkResourceRepairChecks.Run():4;
        if(argv.Length>0 && argv[0]=="--check-client-layout")return argv.Length==1?ClientLayoutChecks.Run():4;
        if(argv.Length>0 && argv[0]=="--inspect-client-layout"){
            if(argv.Length is not (2 or 3))return 4;
            try{
                var pin=LauncherCatalog.Load(Path.Combine(AppContext.BaseDirectory,"launcher-v4.json")).Layout;
                var report=ClientLayoutAudit.Inspect(argv[1],argv.Length==3?argv[2]:null,pin);
                Console.WriteLine(JsonSerializer.Serialize(report));
                return report.ExitCode;
            }catch(Exception){
                // Never echo configuration strings, file contents, account
                // data or raw exception paths. This is a read-only preflight.
                Console.Error.WriteLine("客户端布局不能安全预检。");
                return 4;
            }
        }
        if(argv.Length>0 && argv[0]=="--check-realm-refresh") return argv.Length==1?RealmRefreshChecks.Run():4;
        if(argv.Length>0 && argv[0]=="--check-launch-diagnostics") return argv.Length==1?LaunchDiagnosticsChecks.Run():4;
        if(argv.Length>0 && argv[0]=="--inspect-client-integrity"){
            if(argv.Length!=3)return 4;
            try{
                var pin=LauncherCatalog.Load(Path.Combine(AppContext.BaseDirectory,"launcher-v4.json")).Integrity;
                if(pin==null)return 5;
                var result=ClientAssetAudit.Inspect(argv[1],argv[2],pin);
                Console.WriteLine(JsonSerializer.Serialize(result));
                return result.AllListedMatch?0:6;
            }catch(Exception ex){
                Console.Error.WriteLine(ex is InvalidDataException?ex.Message:"无法验证资源清单："+ex.GetType().Name);
                return 4;
            }
        }
        if(argv.Length>0 && argv[0]=="--check-integrity-manifest") return argv.Length==1?ClientAssetAuditChecks.Run():4;
        if(argv.Length>0 && argv[0]=="--check-combined-update-policy")
            return argv.Length==1?CombinedUpdatePolicyChecks.Run():4;
        if(argv.Length==1 && argv[0]=="--check-v4") return LauncherV4Checks.Run();
        if(argv.Length==1 && argv[0]=="--check-launch-errors") return GameLaunchFailure.Check();
        if(argv.Length==1 && argv[0]=="--check-password-change") return PasswordChangeChecks.Run();
        if(argv.Length==2 && argv[0]=="--check-client") return ClientIntegrity.Check(argv[1]).Ok?0:4;
        if(argv.Contains("--check")){
            if(Endpoint("127.0.0.1").Scheme!="http" || Endpoint("game.example.org").Scheme!="https" ||
               Endpoint("192.168.1.7").Scheme!="https")return 1;
            var start=ClientLauncher.BuildStartInfo(AppContext.BaseDirectory,"192.0.2.5",7001,"test");
            if(start.UseShellExecute || !start.FileName.EndsWith("DNF.exe") || start.Environment["DNF100_CHANNEL_PORT"]!="7001")return 2;
            try{Endpoint("a@host/");return 3;}catch(ArgumentException){}
            var app=new Application(); var win=new MainWindow(); win.Measure(new Size(980,620)); win.Close();return 0;
        }
        return new Application().Run(new MainWindow());
    }
    static readonly string Settings=Path.Combine(ProfileHome(),"launcher3.json");
    static string ProfileHome(){
        // For a separately staged local test, never read or delete the user's usual profile.
        string? testHome=Environment.GetEnvironmentVariable("ELF_LAUNCHER_PROFILE_DIR");
        if(!string.IsNullOrWhiteSpace(testHome) && Path.IsPathFullyQualified(testHome))return Path.GetFullPath(testHome);
        return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),"ElfPoem");
    }
    static readonly HttpClient Http=new(new HttpClientHandler{AllowAutoRedirect=false,UseProxy=false,UseCookies=false}){Timeout=TimeSpan.FromSeconds(10),MaxResponseContentBufferSize=16384};
    static readonly HttpClient PasswordHttp=PasswordChangeClient.ProductionHttp();
    static readonly PasswordChangeClient PasswordChanger=new(PasswordHttp);
    string? passwordChangeHost;
    readonly HashSet<(string Host,string Account)> unresolvedPasswordChanges=new();
    static (string Host,string Account) ChangeKey(string host,string account)=>(host.ToLowerInvariant(),account);
    void RefreshPasswordChangeButton(){
        if(ChangePasswordBtn==null||Server==null||User==null)return;
        bool enabled=string.Equals(passwordChangeHost,Server.Text.Trim(),StringComparison.OrdinalIgnoreCase);
        bool unresolved=unresolvedPasswordChanges.Contains(ChangeKey(Server.Text.Trim(),User.Text.Trim()));
        ChangePasswordBtn.IsEnabled=enabled&&!unresolved;
        ChangePasswordBtn.ToolTip=unresolved?"该区服与账号的改密结果尚未核实；请先通过正常登录确认，不重复提交。":
            enabled?"当前区服已报告自助改密能力；确认提交前会再次检测。":"先检测当前区服；仅明确支持改密且非维护时可用。";
    }
    void UpdatePasswordChangeCapability(RealmLive? live,Realm? realm){
        if(ChangePasswordBtn==null||Server==null)return;
        passwordChangeHost=PasswordChangeClient.Available(live,realm)?Server.Text.Trim():null;
        RefreshPasswordChangeButton();
    }
    void PasswordAccountChanged(object sender,TextChangedEventArgs e)=>RefreshPasswordChangeButton();
    internal bool CheckPasswordChangeCapabilityControls(){
        // Unshown, synthetic UI state only: no network, no request, no Save.
        Server.Text="127.0.0.1";User.Text="fixture-account";
        RenderLive(null);if(ChangePasswordBtn.IsEnabled)return false;
        var granted=new RealmLive(0,false,null,true);
        RenderLive(granted);if(!ChangePasswordBtn.IsEnabled)return false;
        unresolvedPasswordChanges.Add(ChangeKey(Server.Text,User.Text));
        RefreshPasswordChangeButton();if(ChangePasswordBtn.IsEnabled)return false;
        unresolvedPasswordChanges.Remove(ChangeKey(Server.Text,User.Text));
        RefreshPasswordChangeButton();if(!ChangePasswordBtn.IsEnabled)return false;
        Server.Text="fixture.example.invalid";if(ChangePasswordBtn.IsEnabled)return false;
        RenderLive(new RealmLive(0,true,null,true));if(ChangePasswordBtn.IsEnabled)return false;
        RenderLive(new RealmLive(0,false,null));if(ChangePasswordBtn.IsEnabled)return false;
        RenderLive(null);return !ChangePasswordBtn.IsEnabled;
    }
    void OpenPasswordChange(object sender,RoutedEventArgs e){
        if(!Panel.IsEnabled||!ChangePasswordBtn.IsEnabled ||
            !string.Equals(passwordChangeHost,Server.Text.Trim(),StringComparison.OrdinalIgnoreCase) ||
            unresolvedPasswordChanges.Contains(ChangeKey(Server.Text.Trim(),User.Text.Trim())))return;
        var host=Server.Text.Trim();var account=User.Text.Trim();
        ClearPassword();
        if(!LauncherPasswordPolicy.Account(account)){
            ShowState("请输入本次改密账号","账号限1–30个可见ASCII字符；没有发送请求。","error");
            return;
        }
        try{_ = Endpoint(host);}
        catch(ArgumentException){RenderLive(null);ShowState("区服地址无效","没有发送改密请求。","error");return;}
        // Separate modal dialog has only masked password inputs. Never prefill old password
        // from the login panel; no Save(), auth/login, or process start is reached here.
        CancelRealmRefresh();
        Panel.IsEnabled=false;
        try{
            var dialog=new PasswordChangeDialog(host,account,PasswordChanger){Owner=this};
            dialog.ShowDialog();
            if(dialog.Result is {} result){
                if(result.Kind is PasswordChangeKind.Unknown or PasswordChangeKind.Conflict)
                    unresolvedPasswordChanges.Add(ChangeKey(host,account));
                ShowState(result.Title,result.Detail,result.Kind==PasswordChangeKind.Success?"online":"error");
            }
        }finally{ClearPassword();RenderLive(null);Panel.IsEnabled=true;}
    }
    bool _showPassword;
    public MainWindow(){
        InitializeComponent();
        Server.Text="127.0.0.1";
        var dir=AppContext.BaseDirectory;
        Folder.Text=File.Exists(Path.Combine(dir,"DNF.exe"))?dir:Path.GetFullPath("..",dir);
        try{
            var file=File.Exists(Settings)?Settings:Path.Combine(dir,"server.json");
            if(File.Exists(file)&&JsonSerializer.Deserialize<Profile>(File.ReadAllText(file)) is {} p){
                Server.Text=p.Server;if(!string.IsNullOrWhiteSpace(p.Folder))Folder.Text=p.Folder; User.Text=p.User??"";Remember.IsChecked=file==Settings;
            }
        }catch{Detail.Text="连接设置损坏，请重新填写。";}
        LoadCatalog();
        UpdateMetaBadges();
    }
    string ActivePassword=>_showPassword?SecretVisible.Text:Secret.Password;
    void ClearPassword(){
        Secret.Clear();
        SecretVisible.Clear();
    }
    void DragWindow(object sender,MouseButtonEventArgs e){
        if(e.LeftButton==MouseButtonState.Pressed && e.OriginalSource is not Button)DragMove();
    }
    void MinimizeWindow(object sender,RoutedEventArgs e)=>WindowState=WindowState.Minimized;
    void CloseWindow(object sender,RoutedEventArgs e)=>Close();
    void TogglePassword(object sender,RoutedEventArgs e){
        _showPassword=!_showPassword;
        if(_showPassword){
            SecretVisible.Text=Secret.Password;
            Secret.Visibility=Visibility.Collapsed;
            SecretVisible.Visibility=Visibility.Visible;
            EyeBtn.Content="隐藏";
            SecretVisible.Focus();
            SecretVisible.CaretIndex=SecretVisible.Text.Length;
        }else{
            Secret.Password=SecretVisible.Text;
            SecretVisible.Visibility=Visibility.Collapsed;
            Secret.Visibility=Visibility.Visible;
            EyeBtn.Content="显示";
            Secret.Focus();
        }
    }
    void SelectLoginMode(object sender,RoutedEventArgs e)=>SetMode(false);
    void SelectRegisterMode(object sender,RoutedEventArgs e)=>SetMode(true);
    void SetMode(bool isRegister){
        TabLogin.Tag=isRegister?"":"active";
        TabRegister.Tag=isRegister?"active":"";
        LoginBtn.Visibility=isRegister?Visibility.Collapsed:Visibility.Visible;
        LoginBtn.IsDefault=!isRegister;
        RegisterBtn.Visibility=isRegister?Visibility.Visible:Visibility.Collapsed;
        RegisterBtn.IsDefault=isRegister;
        PassHint.Visibility=isRegister?Visibility.Visible:Visibility.Collapsed;
    }
    void ShowInfoTab(object sender,RoutedEventArgs e){
        bool showState=ReferenceEquals(sender,InfoTabState);
        InfoTabGuide.Tag=showState?"":"active";
        InfoTabState.Tag=showState?"active":"";
        InfoGuidePanel.Visibility=showState?Visibility.Collapsed:Visibility.Visible;
        InfoStatePanel.Visibility=showState?Visibility.Visible:Visibility.Collapsed;
        if(showState)UpdateMetaBadges();
    }
    void OnSettingsChanged(object sender,TextChangedEventArgs e){ UpdateMetaBadges(); if(ReferenceEquals(sender,Server)) SyncRealm(); }
    void UpdateMetaBadges(){
        if(Server==null||Folder==null||SchemeBadge==null||HostSummary==null||AuthSummary==null||ClientSummary==null||FooterDot==null)return;
        var host=Server.Text.Trim();
        HostSummary.Text=string.IsNullOrEmpty(host)?"未填写":host;
        bool isLocal=host=="127.0.0.1";
        SchemeBadge.Text=isLocal?"HTTP 5052":"HTTPS 5052";
        AuthSummary.Text=isLocal?"HTTP 5052（本机回环）":"HTTPS 5052（TLS 校验）";
        FooterDot.Fill=new SolidColorBrush(Color.FromRgb(isLocal?(byte)0xDF:(byte)0x8B,isLocal?(byte)0xBD:(byte)0xBF,isLocal?(byte)0x6B:(byte)0xA1));
        var folder=Folder.Text.Trim().Trim('"');
        bool installed=!string.IsNullOrEmpty(folder)&&Path.IsPathFullyQualified(folder)&&File.Exists(Path.Combine(folder,"DNF.exe"));
        ClientSummary.Text=installed?"已找到 DNF.exe":"未找到 DNF.exe";
        ClientSummary.Foreground=new SolidColorBrush(installed?Color.FromRgb(0x75,0xCA,0x7D):Color.FromRgb(0xE4,0x96,0x92));
    }
    static Uri Endpoint(string host){
        return LauncherCatalog.AuthEndpoint(host);
    }
    void Save(Profile p){
        if(Remember.IsChecked!=true){File.Delete(Settings);return;}
        Directory.CreateDirectory(Path.GetDirectoryName(Settings)!);
        var tmp=Settings+"."+Guid.NewGuid().ToString("N");
        File.WriteAllText(tmp,JsonSerializer.Serialize(p));File.Move(tmp,Settings,true);
    }
    void Choose(object sender,RoutedEventArgs e){
        var dialog=new OpenFolderDialog{Title="选择含 DNF.exe 的客户端目录"};
        if(dialog.ShowDialog()==true) Folder.Text=dialog.FolderName;
    }
    void ShowState(string title,string detail,string state="idle",string? ping=null){
        Status.Text=title;Detail.Text=detail;
        var color=state switch{
            "online"=>Color.FromRgb(0x8B,0xBF,0xA1),
            "busy"=>Color.FromRgb(0xDE,0xC7,0x9C),
            "error"=>Color.FromRgb(0xE8,0x5F,0x63),
            _=>Color.FromRgb(0xB4,0xA5,0x8A)
        };
        StatusDot.Fill=new SolidColorBrush(color);
        if(ping!=null)PingBadge.Text=ping;
    }
    async void VerifyClient(object sender,RoutedEventArgs e){
        if(!Panel.IsEnabled)return;
        var folder=Folder.Text.Trim().Trim('"');
        Panel.IsEnabled=false;
        try{
            ShowState("正在校验客户端","仅对照 V34.1.6.0 原包检查三个关键文件，不修改文件。","busy");
            var result=await Task.Run(()=>ClientIntegrity.Check(folder));
            ShowState(result.Ok?"关键文件校验通过":"与原包不一致或无法验证",result.Text,result.Ok?"online":"error");
        }catch(Exception ex){ShowState("无法校验",ex.Message,"error");}
        finally{Panel.IsEnabled=true;}
    }
    async void Probe(object sender,RoutedEventArgs e)=>await Run("health");
    async void Register(object sender,RoutedEventArgs e)=>await Run("register");
    async void Play(object sender,RoutedEventArgs e)=>await Run("login");
    async Task Run(string op){
        if(!Panel.IsEnabled)return;
        CancelRealmRefresh();
        long liveGeneration=_realmGeneration;
        string liveHost=Server.Text.Trim();
        using var trace=op=="login"?LaunchDiagnostics.TryCurrent():null;
        trace?.Mark(LaunchMark.LoginRequested);
        Panel.IsEnabled=false;
        var stage="连接设置";
        bool liveRead=false,didProbe=false;
        RenderLive(null);
        try{
            var p=new Profile(Server.Text.Trim(),Folder.Text.Trim().Trim('"'),User.Text.Trim());
            var password=ActivePassword;
            var uri=Endpoint(p.Server);
            if(op!="health" && (p.User.Length==0||p.User.Any(c=>c<'!'||c>'~')||password.Length==0))throw new ArgumentException("账号限 1–30 个可见英文字符，密码不能为空。");
            if(op=="register" && password.Length<10)throw new ArgumentException("注册密码请使用至少 10 位。");
            bool installed=Path.IsPathFullyQualified(p.Folder)&&File.Exists(Path.Combine(p.Folder,"DNF.exe"));
            if(!installed && op=="login")throw new ArgumentException("未找到 DNF.exe，请选择正确目录。");
            if(op=="register" && MessageBox.Show(this,"在 "+p.Server+" 注册账号 "+p.User+"？","确认注册",MessageBoxButton.OKCancel)!=MessageBoxResult.OK)return;
            Save(p);
            UpdateMetaBadges();
            didProbe=true;stage="解析服务器";ShowState("正在检测",p.Server,"busy","检测中");
            using var timeout=new CancellationTokenSource(TimeSpan.FromSeconds(18));
            var ct=timeout.Token;
            var ips=(await Dns.GetHostAddressesAsync(p.Server,AddressFamily.InterNetwork,ct)).Distinct().ToList();
            if(ips.Count!=1)throw new ArgumentException("服务器需要单一 IPv4 地址，请联系管理员检查域名。");
            var host=ips.Single().ToString();
            stage="频道 7001";var watch=Stopwatch.StartNew();
            using(var socket=new TcpClient()){await socket.ConnectAsync(ips[0],7001,ct);}
            var delay=watch.ElapsedMilliseconds;
            stage="认证 5052";
            using var status=await Http.GetAsync(new Uri(uri,"health"),ct);
            if(!status.IsSuccessStatusCode)throw new ArgumentException("健康检查失败，需要新版云联机服务端。");
            using var health=JsonDocument.Parse(await status.Content.ReadAsStringAsync(ct));
            var live=RealmLive.Read(health.RootElement);
            if(IsCurrentRealm(liveGeneration,liveHost))RenderLive(live);
            liveRead=true;
            bool onMaintenance=live.Maintenance==true || _catalog.Realms.Any(x=>x.Host.Equals(p.Server,StringComparison.OrdinalIgnoreCase) && x.Maintenance);
            if(onMaintenance){ShowState("当前区服维护中","已停止本次登录或注册，请稍后再试。","busy",delay+" ms");return;}
            if(op=="register" && health.RootElement.TryGetProperty("registration",out var reg) && reg.ValueKind==JsonValueKind.False){
                ShowState("本服暂未开放注册","未发送注册请求。","idle",delay+" ms");return;
            }
            if(op=="health"){
                ShowState("服务在线  ·  "+delay+" ms","频道 TCP 握手正常 · "+uri.Scheme.ToUpperInvariant()+" 认证可用\n"+(installed?"已找到 DNF.exe":"请选择游戏目录"),"online",delay+" ms");return;
            }
            var mac=ClientLauncher.GetLocalMac()??throw new ArgumentException("未找到可用网卡，请检查网络。");
            stage=op=="login"?"登录":"注册";
            using var body=new StringContent(JsonSerializer.Serialize(new{account=p.User,password,mac}),Encoding.UTF8,"application/json");
            using var result=await Http.PostAsync(new Uri(uri,"auth/"+op),body,ct);
            using var doc=JsonDocument.Parse(await result.Content.ReadAsStringAsync(ct));
            if(!result.IsSuccessStatusCode||!doc.RootElement.GetProperty("ok").GetBoolean()){
                trace?.Mark(LaunchMark.AuthenticationRejected);
                ShowState(stage+"未完成",doc.RootElement.TryGetProperty("error",out var error)?error.GetString()??"请重试":"请检查账号或联系管理员。","error",delay+" ms");return;
            }
            if(op=="register"){
                ShowState("注册成功","已自动切回登录模式，请点击登录并启动游戏。","online",delay+" ms");
                SetMode(false);
                return;
            }
            // Only an explicitly requested, successfully authenticated normal login
            // clears a session-local unknown/conflicting self-service password outcome.
            trace?.Mark(LaunchMark.AuthenticationVerified);
            unresolvedPasswordChanges.Remove(ChangeKey(p.Server,p.User));
            RefreshPasswordChangeButton();
            ClearPassword();stage="启动客户端";
            ProcessStartInfo startInfo;
            trace?.Mark(LaunchMark.LocalConfigResolving);
            try{startInfo=ClientLauncher.BuildStartInfo(p.Folder,host,7001,p.User);}
            catch{trace?.Mark(LaunchMark.LocalConfigFailed);throw;}
            trace?.Mark(LaunchMark.LocalConfigReady);
            Process process;
            // This catch is limited to process creation; HTTP/authentication errors
            // must never be described as an already verified password.
            try{
                trace?.Mark(LaunchMark.ProcessStartAttempt);
                process=Process.Start(startInfo)??throw new InvalidOperationException("未创建客户端进程。");
            }catch(Exception ex) when(ex is System.ComponentModel.Win32Exception or InvalidOperationException){
                if(ex is System.ComponentModel.Win32Exception win)trace?.Win32Error(win.NativeErrorCode);
                else trace?.Mark(LaunchMark.ProcessStartInvalidOperation);
                var notice=GameLaunchFailure.Classify(ex,LaunchDiagnostics.HasCandidateScript(AppContext.BaseDirectory));
                ShowState(notice.Title,notice.Detail,"error",delay+" ms");
                if(notice.RequiresAdministrator && notice.ManualInstructions!=null)
                    MessageBox.Show(this,notice.ManualInstructions,"Windows 740 · 请手动确认管理员权限",
                        MessageBoxButton.OK,MessageBoxImage.Warning);
                return;
            }catch{trace?.Mark(LaunchMark.ProcessStartUnexpectedFailure);throw;}
            using(process){
                try{
                    int pid=process.Id;
                    trace?.Started(pid);
                    ShowState("已启动客户端","进程号 "+pid+" · 等待游戏窗口","online",delay+" ms");
                    await Task.Delay(1800);
                    if(process.HasExited){
                        int code=process.ExitCode;trace?.Exited(code);
                        ShowState("客户端已退出",$"退出码 0x{code:X8} · 请检查目录与版本。","error");
                    }else{
                        trace?.Mark(LaunchMark.AliveAfterInitialProbe);
                        WindowState=WindowState.Minimized;
                    }
                }catch{trace?.Mark(LaunchMark.ObservationFailed);throw;}
            }
        }
        catch(ArgumentException ex){ShowState("请检查设置",ex.Message,"error","异常");}
        catch(OperationCanceledException){ShowState(stage+"超时","请检查网络和对应端口。","error","超时");}
        catch(HttpRequestException ex){ShowState(stage+"失败",ex.HttpRequestError==HttpRequestError.SecureConnectionError?"证书或 TLS 握手失败。请检查域名、系统时间和服务器证书。":"请确认认证服务和 5052 端口可用。","error","失败");}
        catch(SocketException){ShowState(stage+"失败","请检查服务器地址、网络和端口。","error","离线");}
        catch(Exception ex){ShowState(stage+"失败",ex.Message,"error","异常");}
        finally{if(!liveRead&&IsCurrentRealm(liveGeneration,liveHost))RenderLive(null,didProbe);Panel.IsEnabled=true;}
    }
}
