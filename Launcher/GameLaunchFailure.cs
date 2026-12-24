using System;
using System.ComponentModel;

namespace Elf;

/// <summary>Only used after authentication succeeded and creation of the game process failed.</summary>
internal sealed record LaunchFailureNotice(
    bool RequiresAdministrator,
    string Title,
    string Detail,
    string? ManualInstructions);

internal static class GameLaunchFailure
{
    internal const int ErrorElevationRequired=740;

    internal static LaunchFailureNotice Classify(Exception error,bool packagedCandidate=false)
    {
        if(error is Win32Exception win && win.NativeErrorCode==ErrorElevationRequired)
        {
            return new(true,
                "密码认证通过，游戏未启动",
                "Windows 错误 740：游戏需要管理员权限。请查看手动重启说明。",
                packagedCandidate?
                    "账号和密码已通过服务器验证，但 Windows 要求提升权限，游戏没有启动。\n\n"+
                    "如果你确认本次候选及启动脚本来源可信，并愿意授予管理员权限：\n"+
                    "1. 关闭当前登录器，手动以管理员身份打开 Windows PowerShell；自行确认系统 UAC。\n"+
                    "2. 进入同一个候选文件夹（Start-Local-Launcher.ps1 所在位置）。\n"+
                    "3. 执行原 Start-Local-Launcher.ps1，-Dotnet 参数使用原先同一个 dotnet.exe 的完整路径。\n"+
                    "   示例：& .\\Start-Local-Launcher.ps1 -Dotnet \"<此前使用的 dotnet.exe 完整路径>\"。\n"+
                    "   请勿直接右键裸 DnfBridge.exe；原脚本保留独立服务目录和测试 Profile。\n"+
                    "4. 重新选择原服务器和客户端目录、重新输入密码，正常点击“登录并启动游戏”。\n\n"+
                    "本登录器不会自动提升权限或保存密码，不需要关闭防护、修改系统设置或游戏文件。":
                "账号和密码已通过服务器验证，但 Windows 要求提升权限，游戏没有启动。\n\n"+
                "如果你确认这份本地登录器来源可信，并愿意授予管理员权限：\n"+
                "1. 关闭当前登录器。\n"+
                "2. 在资源管理器找到刚才使用的同一个 DnfBridge.exe，右键选择“以管理员身份运行”。\n"+
                "3. 在 Windows 的 UAC 提示中自行确认；不确定就取消。\n"+
                "4. 重新选择本次服务器和客户端目录，重新输入密码，点击“登录并启动游戏”。\n\n"+
                "本登录器不会自动提升权限或保存密码，不需要关闭防护、修改系统设置或游戏文件。");
        }
        var detail=error is Win32Exception other
            ? $"Windows 错误 {other.NativeErrorCode}：{other.Message}"
            : error.Message;
        return new(false,"密码认证通过，游戏未启动",
            detail+"\n请检查客户端目录与版本，再重试。",null);
    }

    // Pure classifier tests: no game process, UAC dialog, account or network request.
    internal static int Check()
    {
        var elevated=Classify(new Win32Exception(740,"test"));
        if(!elevated.RequiresAdministrator || !elevated.Title.Contains("密码认证通过") ||
           !elevated.Title.Contains("游戏未启动") || !elevated.Detail.Contains("740") ||
           elevated.ManualInstructions is null || !elevated.ManualInstructions.Contains("同一个 DnfBridge.exe") ||
           !elevated.ManualInstructions.Contains("以管理员身份运行") ||
           !elevated.ManualInstructions.Contains("重新输入密码") ||
           !elevated.ManualInstructions.Contains("自行确认"))return 1;
        foreach(int code in new[]{2,5,193,1223})
        {
            var ordinary=Classify(new Win32Exception(code,"test"));
            if(ordinary.RequiresAdministrator || ordinary.ManualInstructions!=null ||
               !ordinary.Detail.Contains($"Windows 错误 {code}：") ||
               !ordinary.Title.Contains("游戏未启动"))return 2;
        }
        var unexpected=Classify(new InvalidOperationException("test"));
        if(unexpected.RequiresAdministrator || unexpected.ManualInstructions!=null ||
           !unexpected.Detail.Contains("test"))return 3;
        return 0;
    }
}
