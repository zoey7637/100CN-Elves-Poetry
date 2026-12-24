using System;
using System.IO;
using System.Linq;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;
using Microsoft.Win32;

namespace Elf;
public partial class MainWindow
{
    LauncherCatalog _catalog = new(1,[LauncherCatalog.Local]);
    bool _picking;
    long _realmGeneration;
    CancellationTokenSource? _realmRefresh;
    bool _realmClosed;
    DispatcherTimer? _realmExpiryTimer;
    long? _realmExpiresAt;
    const long RealmLifetimeMillis=30_000;
    // Internal fixture hooks; normal UI uses fixed catalog endpoint and monotonic clock.
    Func<string,CancellationToken,Task<RealmLive>>? _realmFetchFixture;
    Func<long>? _realmClockFixture;
    Task? _realmUiRequestFixture;
    long RealmNow()=>_realmClockFixture?.Invoke()??Environment.TickCount64;
    bool IsCurrentRealm(long generation,string host)=>!_realmClosed&&generation==_realmGeneration&&
        host.Equals(Server.Text.Trim(),StringComparison.OrdinalIgnoreCase);

    void CancelRealmRefresh(){
        ++_realmGeneration;
        var old=_realmRefresh;
        _realmRefresh=null;
        try{old?.Cancel();}catch{/* latest generation is the final authority */}
    }
    Task RefreshRealmFromUi(){
        var task=RefreshRealmAsync();
        if(_realmFetchFixture!=null)_realmUiRequestFixture=task;
        return task;
    }
    async void RefreshRealmStatus(object sender,RoutedEventArgs e){
        if(Panel.IsEnabled)await RefreshRealmFromUi();
    }
    async Task RefreshRealmAsync(){
        if(_realmClosed||_picking)return;
        CancelRealmRefresh();
        string host=Server.Text.Trim();
        long generation=_realmGeneration;
        RenderLive(null,phase:RealmStatusPhase.Refreshing);
        using var request=new CancellationTokenSource();
        _realmRefresh=request;
        bool Current()=>IsCurrentRealm(generation,host);
        try{
            _=LauncherCatalog.AuthEndpoint(host);
            var fetch=_realmFetchFixture??RealmStatusClient.FetchAsync;
            var state=await fetch(host,request.Token);
            if(Current())RenderLive(state);
        }catch(Exception){
            // Cancellation by a newer generation and all stale responses
            // (including a stale error) are discarded, not rendered.
            if(Current())RenderLive(null,true);
        }finally{
            if(ReferenceEquals(_realmRefresh,request))_realmRefresh=null;
        }
    }
    void StopRealmExpiry(){
        _realmExpiresAt=null;
        _realmExpiryTimer?.Stop();
    }
    void ExpireRealmStatusIfDue(){
        if(_realmExpiresAt is long when&&RealmNow()>=when)
            RenderLive(null,phase:RealmStatusPhase.Expired);
    }
    protected override void OnClosed(EventArgs e){
        _realmClosed=true;
        CancelRealmRefresh();
        StopRealmExpiry();
        base.OnClosed(e);
    }
    void LoadCatalog(){
        try{
            _catalog=LauncherCatalog.Load(Path.Combine(AppContext.BaseDirectory,"launcher-v4.json"));
        }catch(Exception ex){
            _catalog=new(1,[LauncherCatalog.Local]);
            Detail.Text="区服清单无效，仅保留本机与手动输入："+ex.Message;
        }
        SetCombinedUpdatePolicy();
        AuditBtn.IsEnabled=_catalog.Integrity!=null;
        AuditBtn.ToolTip=_catalog.Integrity is {} inventory ? "只读核验发行方清单 "+inventory.Label+" 列出的资源" : "发行者尚未配置可信资源清单";
        RealmPicker.ItemsSource=_catalog.Realms;
        SyncRealm();
    }
    async void ChooseRealm(object sender,SelectionChangedEventArgs e){
        if(_picking || RealmPicker.SelectedItem is not Realm r) return;
        if(!r.Host.Equals(Server.Text,StringComparison.Ordinal))Server.Text=r.Host;
        else SyncRealm();
        // Only an explicit, visible picker action starts network I/O. Startup,
        // programmatic catalog sync, and manually typing an address do not.
        // The synthetic injected fetch lets the unshown WPF fixture drive
        // this identical selection event without any real/global network.
        if((IsLoaded||_realmFetchFixture!=null)&&Panel.IsEnabled&&!_realmClosed)
            await RefreshRealmFromUi();
    }
    void SyncRealm(){
        if(RealmPicker==null||RegionNotice==null||_picking)return;
        CancelRealmRefresh();
        _picking=true;
        try{
            var r=_catalog.Realms.FirstOrDefault(x=>x.Host.Equals(Server.Text.Trim(),StringComparison.OrdinalIgnoreCase));
            RealmPicker.SelectedItem=r;
            RenderLive(null);
        }finally{_picking=false;}
    }
    void RenderLive(RealmLive? state,bool unavailable=false,RealmStatusPhase? phase=null){
        if(LiveCount==null||RegionNotice==null||Server==null)return;
        StopRealmExpiry();
        RealmStatusPhase actual=phase??(state!=null?RealmStatusPhase.Ready:unavailable?RealmStatusPhase.Failed:RealmStatusPhase.Pending);
        if(actual!=RealmStatusPhase.Ready)state=null;
        var realm=_catalog.Realms.FirstOrDefault(x=>x.Host.Equals(Server.Text.Trim(),StringComparison.OrdinalIgnoreCase));
        UpdatePasswordChangeCapability(state,realm);
        var display=RealmPresentation.Compose(realm,state,actual);
        LiveCount.Text=display.Count;
        LiveCount.Foreground=new SolidColorBrush(state?.Players!=null?Color.FromRgb(0x8B,0xBF,0xA1):
            actual==RealmStatusPhase.Failed?Color.FromRgb(0xE4,0x96,0x92):Color.FromRgb(0xA5,0xAE,0xBC));
        LiveCount.ToolTip=state!=null?"检测于 "+DateTime.Now.ToString("HH:mm:ss")+"；在线为已登记游戏角色，不是登录账号。仅认证状态，不代表游戏频道可连接。"+
            (state.Maintenance==null?" 维护状态未提供。":""):
            "尚无当前可信的在线人数/维护状态，不表示在线人数为0。可刷新状态；本地维护公告仍保留。";
        RegionNotice.Text=display.Notice;
        RegionNotice.ToolTip=display.Notice+(state==null?"；尚未确认服务端状态。":"");
        if(state!=null){
            _realmExpiresAt=RealmNow()+RealmLifetimeMillis;
            if(_realmExpiryTimer==null){
                _realmExpiryTimer=new DispatcherTimer{Interval=TimeSpan.FromSeconds(1)};
                _realmExpiryTimer.Tick+=(_,__)=>ExpireRealmStatusIfDue();
            }
            if(!_realmClosed)_realmExpiryTimer.Start();
        }
    }
    async void AuditAssets(object sender,RoutedEventArgs e)
    {
        if(!Panel.IsEnabled||_catalog.Integrity is not {} pin)return;
        string client=Folder.Text.Trim().Trim('"');
        var media=new OpenFolderDialog{Title="选择可信发行者资源清单所在的独立本地目录"};
        if(media.ShowDialog(this)!=true)return;
        if(MessageBox.Show(this,"只读检查发行者清单 "+pin.Label+" 明确列出的资源。可能读取较多文件而耗时；不会修复、下载、启动游戏或更改登录设置。未列出的文件不验证。","确认资源校验",MessageBoxButton.OKCancel,MessageBoxImage.Information)!=MessageBoxResult.OK)return;
        Panel.IsEnabled=false;AuditBtn.IsEnabled=false;
        try{
            ShowState("正在核验发行资源","正在只读比对发行者固定的资源清单及 SHA-256；不会修改客户端。","busy");
            var report=await Task.Run(()=>ClientAssetAudit.Inspect(client,media.FolderName,pin));
            var issue=report.Issues.FirstOrDefault();
            string detail=$"列出 {report.ListedFiles} 项，通过 {report.MatchedFiles}；缺失 {report.MissingFiles}、大小差异 {report.SizeMismatches}、哈希差异 {report.HashMismatches}、无法安全读取 {report.UnreadableFiles+report.UnsafePaths}。";
            if(issue!=null)detail+=" 首个问题："+(issue.Path.Length>54?issue.Path[..54]+"…":issue.Path)+"。";
            ShowState(report.AllListedMatch?"清单所列资源均匹配":"清单部分资源不匹配",detail+" 未列出文件和可游玩性未验证。",report.AllListedMatch?"online":"error");
        }catch(Exception ex){
            ShowState("未通过可信资源校验",ex is InvalidDataException?ex.Message:"无法安全读取指定目录或清单；没有修改任何文件。","error");
        }finally{
            Panel.IsEnabled=true;AuditBtn.IsEnabled=_catalog.Integrity!=null;
        }
    }
    void SetCombinedUpdatePolicy(){
        PatchBtn.IsEnabled=false;
        RepairBtn.IsEnabled=false;
        PatchBtn.ToolTip=CandidateUpdatePolicy.DisabledMessage;
        RepairBtn.ToolTip=CandidateUpdatePolicy.DisabledMessage;
    }
    internal bool CheckCombinedUpdateButtons(LauncherCatalog catalog){
        _catalog=catalog;
        SetCombinedUpdatePolicy();
        return !PatchBtn.IsEnabled&&!RepairBtn.IsEnabled&&
            Equals(PatchBtn.ToolTip,CandidateUpdatePolicy.DisabledMessage)&&
            Equals(RepairBtn.ToolTip,CandidateUpdatePolicy.DisabledMessage);
    }
    void ApplyPatch(object sender,RoutedEventArgs e)=>
        ShowState("修复与更新暂未开放",CandidateUpdatePolicy.DisabledMessage,"idle");
    void RepairCopy(object sender,RoutedEventArgs e)=>
        ShowState("修复与更新暂未开放",CandidateUpdatePolicy.DisabledMessage,"idle");
}
