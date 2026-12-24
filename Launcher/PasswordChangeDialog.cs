using System;
using System.ComponentModel;
using System.Threading;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace Elf;

internal sealed class PasswordChangeDialog:Window
{
    readonly string host,account;
    readonly PasswordChangeClient client;
    readonly PasswordBox oldBox=new(){MaxLength=64,Margin=new Thickness(0,4,0,9),Padding=new Thickness(9,7,9,7)};
    readonly PasswordBox nextBox=new(){MaxLength=64,Margin=new Thickness(0,4,0,9),Padding=new Thickness(9,7,9,7)};
    readonly PasswordBox confirmBox=new(){MaxLength=64,Margin=new Thickness(0,4,0,9),Padding=new Thickness(9,7,9,7)};
    readonly Button submit=new(){Content="确认修改密码",MinWidth=145,Padding=new Thickness(14,8,14,8),Margin=new Thickness(8,0,0,0),IsDefault=false};
    readonly Button cancel=new(){Content="返回登录",MinWidth=95,Padding=new Thickness(14,8,14,8),IsCancel=false};
    readonly TextBlock outcome=new(){TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,6,0,12)};
    bool busy,attempted;
    internal PasswordChangeResult? Result{get;private set;}
    internal PasswordChangeDialog(string server,string selectedAccount,PasswordChangeClient transport)
    {
        host=server;account=selectedAccount;client=transport;
        Title="修改游戏密码";Width=466;SizeToContent=SizeToContent.Height;ResizeMode=ResizeMode.NoResize;
        WindowStartupLocation=WindowStartupLocation.CenterOwner;
        FontFamily=new FontFamily("Microsoft YaHei UI");FontSize=13;
        Background=new SolidColorBrush(Color.FromRgb(24,27,38));Foreground=Brushes.WhiteSmoke;
        var root=new StackPanel{Margin=new Thickness(23,18,23,21)};
        root.Children.Add(new TextBlock{Text="修改密码",FontSize=22,FontWeight=FontWeights.SemiBold,Margin=new Thickness(0,0,0,7)});
        root.Children.Add(new TextBlock{Text="区服："+host+"\n账号："+account,TextWrapping=TextWrapping.Wrap,Margin=new Thickness(0,0,0,12),Foreground=Brushes.Wheat});
        root.Children.Add(new TextBlock{Text="旧密码（当前账号）"});
        root.Children.Add(oldBox);
        root.Children.Add(new TextBlock{Text="新密码（15–64 字符，不能等于旧密码或账号）"});
        root.Children.Add(nextBox);
        root.Children.Add(new TextBlock{Text="再次输入新密码"});
        root.Children.Add(confirmBox);
        root.Children.Add(new TextBlock{Text="提交前重新检测区服。确认修改后需重新登录；已有游戏会话可能需要重新连接。不会保存密码或自动启动游戏。",
            TextWrapping=TextWrapping.Wrap,Foreground=Brushes.Wheat,Margin=new Thickness(0,2,0,5)});
        root.Children.Add(outcome);
        var row=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right};
        row.Children.Add(cancel);row.Children.Add(submit);root.Children.Add(row);
        Content=root;
        submit.Click+=async (_,_)=>await ConfirmAsync();
        cancel.Click+=(_,_)=>{if(!busy)Close();};
        Loaded+=(_,_)=>oldBox.Focus();
        PreviewKeyDown+=(_,args)=>{if(args.Key==Key.Escape&&!busy){args.Handled=true;Close();}};

    }
    void ClearSecrets(){oldBox.Clear();nextBox.Clear();confirmBox.Clear();}
    void SetInput(bool enabled){oldBox.IsEnabled=nextBox.IsEnabled=confirmBox.IsEnabled=submit.IsEnabled=enabled;}
    private async Task ConfirmAsync()
    {
        if(busy||attempted)return;
        string old=oldBox.Password,next=nextBox.Password,confirm=confirmBox.Password;
        ClearSecrets();
        if(!LauncherPasswordPolicy.Valid(account,old,next,confirm)){
            outcome.Text=PasswordChangeResult.Of(PasswordChangeKind.InvalidInput).Detail+
                "\n新密码不能全空白、含控制/格式字符、仅一个字符重复；两次必须完全一致。";
            old=next=confirm="";
            return;
        }
        // The user deliberately pressed the labeled confirm button in a dialog showing
        // the exact account and host. No credential is taken from the login field.
        attempted=true;busy=true;SetInput(false);cancel.IsEnabled=false;
        outcome.Text="正在检查区服并提交一次改密请求，请稍候。";
        try{
            using var deadline=new CancellationTokenSource(TimeSpan.FromSeconds(22));
            Task<PasswordChangeResult> pending=client.SubmitAsync(host,account,old,next,confirm,deadline.Token);
            old=next=confirm=""; // release local references; never persist or print immutable password strings
            Result=await pending;
        }catch(Exception){Result=PasswordChangeResult.Of(PasswordChangeKind.Unknown);}
        finally{
            old=next=confirm="";ClearSecrets();busy=false;cancel.IsEnabled=true;SetInput(false);
        }
        outcome.Text=Result!.Title+"\n"+Result.Detail;
        // User returns to login manually. This dialog cannot submit again after an attempt.
    }
    protected override void OnClosing(CancelEventArgs e)
    {
        if(busy){e.Cancel=true;return;}
        ClearSecrets();base.OnClosing(e);
    }
    internal bool CheckUnshownControls()
    {
        // Unshown WPF structure check only; no ShowDialog, no transport invocation.
        bool blank=oldBox.Password.Length==0&&nextBox.Password.Length==0&&confirmBox.Password.Length==0;
        oldBox.Password="fixture-old";nextBox.Password="fixture-new";confirmBox.Password="fixture-new";
        ClearSecrets();
        return blank&&oldBox.MaxLength==64&&nextBox.MaxLength==64&&confirmBox.MaxLength==64&&
            oldBox.Password.Length==0&&nextBox.Password.Length==0&&confirmBox.Password.Length==0&&!submit.IsDefault;
    }
}
