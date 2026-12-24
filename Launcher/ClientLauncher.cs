using System.Linq;
using System.Net.NetworkInformation;
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text.Json;
using System.Net;

namespace DnfLauncher;

public static class ClientLauncher
{
	public const string ClientExeName = "DNF.exe";

	public const string ExpectedClientDirName = "DNF_SEASON4_OB_V34.1.6.0";

	public static string BuildLaunchArgs(string host, int port)
	{
		return $"99?{host}?{port}?0?de509f65e9ccaae621cb7278fc2b8e6c?01?1?0?0?0?0?1?9n2b1c8r3w7y?0?0?19847";
	}

	public static string ComputeServerRoot(string clientDir)
	{
		string? directoryName = Path.GetDirectoryName(Path.TrimEndingDirectorySeparator(Path.GetFullPath(clientDir)));
		if (directoryName != null)
		{
			return Path.Combine(directoryName, "FreshRoot");
		}
		return Path.Combine(Path.GetFullPath(clientDir), "FreshRoot");
	}

	public static ProcessStartInfo BuildStartInfo(string clientDir, string host, int port, string account)
	{
		clientDir = Path.GetFullPath(clientDir);
		ProcessStartInfo processStartInfo = new ProcessStartInfo(Path.Combine(clientDir, "DNF.exe"), BuildLaunchArgs(host, port));
		processStartInfo.WorkingDirectory = clientDir;
		processStartInfo.UseShellExecute = false;
		IDictionary<string, string?> environment = processStartInfo.Environment;
		string value;
		if (!IPAddress.TryParse(host, out IPAddress? address) || !IPAddress.IsLoopback(address))
		{
			value = clientDir;
		}
		else
		{
			value = (Directory.Exists(ComputeServerRoot(clientDir)) ? ComputeServerRoot(clientDir) : clientDir);
            var testRoot=Environment.GetEnvironmentVariable("ELF_LOCAL_SERVER_ROOT");
            if (!string.IsNullOrWhiteSpace(testRoot)) {
                if (!Path.IsPathFullyQualified(testRoot))throw new ArgumentException("独立本机服务目录必须是绝对路径。");
                var full=Elf.VerifiedRepair.FullLocal(testRoot);
                var cfg=Path.Combine(full,"config.json");
                Elf.VerifiedRepair.NoLink(cfg);
                using var stream=new FileStream(cfg,FileMode.Open,FileAccess.Read,FileShare.Read);
                if(stream.Length>65536)throw new InvalidDataException("独立本机服务配置文件过大。");
                using var parsed=JsonDocument.Parse(stream);
                var r=parsed.RootElement;
                if (!r.TryGetProperty("publicAddress",out var ip)||ip.ValueKind!=JsonValueKind.String||ip.GetString()!="127.0.0.1"||
                    !r.TryGetProperty("channelPort",out var ch)||ch.ValueKind!=JsonValueKind.Number||!ch.TryGetInt32(out var n)||n!=port)
                    throw new InvalidDataException("独立服务目录的回环地址或频道端口与本次启动不匹配。");
                value=full;
            }
		}
		environment["DNF100_SERVER_ROOT"] = value;
		processStartInfo.Environment["DNF100_CLIENT_ROOT"] = clientDir;
		processStartInfo.Environment["DNF100_PACKAGE1"] = clientDir;
		processStartInfo.Environment["DNF100_CHANNEL_HOST"] = host;
		processStartInfo.Environment["DNF100_CHANNEL_PORT"] = port.ToString();
		processStartInfo.Environment["DNF100_LOCAL_ACCOUNT"] = account;
		processStartInfo.Environment["AMIOKWSDOLN16HCHF9YWS530KM5D78QA"] = "06B07E94";
		return processStartInfo;
	}

	public static string? GetLocalMac()
	{
		try
		{
			foreach (NetworkInterface item in (from n in NetworkInterface.GetAllNetworkInterfaces()
				where n.OperationalStatus == OperationalStatus.Up && n.NetworkInterfaceType != NetworkInterfaceType.Loopback && n.NetworkInterfaceType != NetworkInterfaceType.Tunnel
				select n).OrderBy((NetworkInterface n) =>
			{
				if (n.NetworkInterfaceType == NetworkInterfaceType.Ethernet)
				{
					return 0;
				}
				return (n.NetworkInterfaceType == NetworkInterfaceType.Wireless80211) ? 1 : 2;
			}).ToList())
			{
				string text = item.GetPhysicalAddress().ToString().ToLowerInvariant();
				if (text.Length == 12 && text.All((char c) => (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
				{
					return text;
				}
			}
		}
		catch
		{
		}
		return null;
	}

	}