using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FreshRoot;

public static class Program
{
	public static async Task<int> Main(string[] args)
	{
		Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
		try
		{
			string root = Directory.GetCurrentDirectory();
			int num = Array.IndexOf(args, "--root");
			if (num >= 0)
			{
				if (num + 1 >= args.Length)
				{
					throw new ArgumentException("--root requires a directory");
				}
				root = Path.GetFullPath(args[num + 1]);
			}
			Directory.CreateDirectory(root);
			FileLog fileLog = new FileLog(root);
			string text = args.FirstOrDefault() ?? "status";
			AppConfig appConfig = AppConfig.Load(root, fileLog);
			int num2 = Array.IndexOf(args, "--game-ip");
			if (num2 >= 0)
			{
				if (num2 + 1 >= args.Length)
				{
					throw new ArgumentException("--game-ip requires an IP address");
				}
				string text2 = args[num2 + 1].Trim();
				if (!IPAddress.TryParse(text2, out IPAddress _))
				{
					throw new ArgumentException("--game-ip invalid IP address: " + args[num2 + 1]);
				}
				appConfig.PublicAddress = text2;
                fileLog.Write("config game-ip override public=" + appConfig.PublicAddress);
			}
			switch (text)
			{
			case "run":
				fileLog.Write("DIAG blade2021 enabled=" + Blade2021.Enabled);
				return await RunAsync(root, appConfig, fileLog);
			case "start":
				return Start(root, fileLog);
			case "stop":
				return Stop(root, fileLog);
			case "status":
				return Status(root, appConfig, fileLog);
			case "preflight":
				return Preflight(root, appConfig, fileLog);
			case "initialize-db":
			{
                Directory.CreateDirectory(Path.Combine(root,"state"));
                using var migrationInstance=new FileStream(Path.Combine(root,"state","server.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
				CharStore charStore3 = new CharStore(appConfig, fileLog, root);
				var (flag2, text4) = charStore3.InitializeDb();
				fileLog.Write("initialize-db " + (flag2 ? "PASS " : "FAIL ") + text4 + " backend=" + charStore3.Backend);
				return (!flag2) ? 1 : 0;
			}
			case "validate-db":
			{
				CharStore charStore2 = new CharStore(appConfig, fileLog, root);
				var (flag, text3) = charStore2.ValidateDb();
				fileLog.Write("validate-db " + (flag ? "PASS " : "FAIL ") + text3 + " backend=" + charStore2.Backend);
				return (!flag) ? 1 : 0;
			}
			case "create-account":
			{
				string[] array = args.Where((string a) => a != "--root" && a != root).ToArray();
				if (array.Length < 3)
				{
					Console.WriteLine("usage: create-account <account> <password> [--root <dir>]");
					return 1;
				}
                Directory.CreateDirectory(Path.Combine(root,"state"));
                using var accountInstance=new FileStream(Path.Combine(root,"state","server.lock"),FileMode.OpenOrCreate,FileAccess.ReadWrite,FileShare.None);
                CharStore charStore = new CharStore(appConfig, fileLog, root);
                if (!charStore.CreateAccount(array[1],array[2]))
                    throw new InvalidOperationException("Account already exists; password was not changed.");
				fileLog.Write("create-account " + array[1] + " backend=" + charStore.Backend);
				return 0;
			}
			default:
				Console.WriteLine("Commands: run | start | stop | status | preflight | initialize-db | validate-db | create-account <account> <password>");
				Console.WriteLine("Options: --root <dir>  --game-ip <ip>  (overrides config.json publicAddress for run)");
				return 1;
			}
		}
		catch (Exception value)
		{
			Console.Error.WriteLine(value);
			return 1;
		}
	}

	private static string PidPath(string root)
	{
		return Path.Combine(root, "state", "server.pid");
	}

	private static string ReadyPath(string root)
	{
		return Path.Combine(root, "state", "ready");
	}

	private static async Task<int> RunAsync(string root, AppConfig cfg, FileLog log)
	{
		Directory.CreateDirectory(Path.Combine(root, "state"));
		using var instance = new FileStream(Path.Combine(root,"state","server.lock"), FileMode.OpenOrCreate, FileAccess.ReadWrite, FileShare.None);
        File.Delete(ReadyPath(root));
        var bind = IPAddress.Parse(Environment.GetEnvironmentVariable("ELF_BIND") ?? "127.0.0.1");
        if (bind.AddressFamily != AddressFamily.InterNetwork || !IPAddress.TryParse(cfg.PublicAddress,out var advertised) || advertised.AddressFamily != AddressFamily.InterNetwork ||
            (!IPAddress.IsLoopback(bind) && (advertised.Equals(IPAddress.Any) || IPAddress.IsLoopback(advertised))))
            throw new InvalidDataException("Set publicAddress to the server IPv4 before remote use.");
        File.WriteAllText(PidPath(root), Environment.ProcessId.ToString());
		PvfResources.Initialize(cfg, log, root);
		CharStore charStore = new CharStore(cfg, log, root);
        if (charStore.PostgresUp && !charStore.ValidateDb().Ok)
            throw new InvalidDataException("PostgreSQL credential schema not ready; run initialize-db on the intended database before starting.");
		// 点券是账号级的：启动时把同一账号下各角色的余额对齐成该账号最大值（幂等）。
		charStore.AlignAccountCera();
		// File mode must not retry an unavailable database for each warmup module.
		if (charStore.PostgresUp)
			PvfModuleCache.Initialize(cfg, log);
		else
			log.Write("DIAG pvf-cache database skipped backend=file-fallback");
		try
		{
			Stopwatch cacheWatch = Stopwatch.StartNew();
			string autoReport = AutogenDungeons.Warmup();
			int noDropCount = DungeonDropRules.Warmup();
			int questCount = QuestCatalog.Warmup();
			int skillCount = SkillBranches.Warmup();
			string equipReport = EquipmentCatalog.Warmup();
			int npcQuestCount = NpcQuests.Warmup();
			int pastQuestCount = PastQuests.Warmup();
			int rewardCount = QuestRewards.Warmup();
			int shopCount = NpcShopCatalog.Warmup();
			int emblemCount = EmblemCatalog.Warmup();
			int enchantCount = EnchantCatalog.Warmup();
			int giftCount = GiftCatalog.Warmup();
			int cargoCount = AccountCargoPolicy.Warmup();
			int growthCount = GrowthBoosterCatalog.Warmup();
			int battlePassCount = BattlePassCatalog.Warmup();
			int namedMonsterCount = NamedMonsterCatalog.Warmup();
			string talismanPoolReport = CharStore.WarmupTalismanPools();
			string runeBoxReport = RuneBoxCatalog.Warmup();
			string specialRewardReport = SpecialRewardCatalog.Warmup()+" "+SpecialRewardCatalog.BuildReport;
			string bossDropReport = BossDropCatalog.Warmup()+" "+BossDropCatalog.BuildReport;
			string assetReport = PvfAssetCache.WarmupAll();
			log.Write($"DIAG pvf-cache warmup autogen=[{autoReport}] noDrop={noDropCount} quests={questCount} skills={skillCount} equip=[{equipReport}] npcQuests={npcQuestCount} pastQuests={pastQuestCount} rewards={rewardCount} shops={shopCount} emblems={emblemCount} enchants={enchantCount} gifts={giftCount} cargoPolicy={cargoCount} growth={growthCount} battlePass={battlePassCount} namedMonsters={namedMonsterCount} talisman=[{talismanPoolReport}] runeBoxes=[{runeBoxReport}] specialRewards=[{specialRewardReport}] bossDrops=[{bossDropReport}] {assetReport} ms={cacheWatch.ElapsedMilliseconds}");
		}
		catch (Exception ex)
		{
			log.Write($"DIAG pvf-cache warmup-failed reason=\"{ex.Message}\"");
		}
		PvfResources.ReleaseArchive();
		ChannelTable channelTable = ChannelTable.Load(Path.Combine(root, cfg.ChannelScriptPath), log);
		log.Write($"freshroot starting backend={charStore.Backend} channels={channelTable.Channels.Count} endpoints={channelTable.Endpoints.Count} channelPort={cfg.ChannelPort} gamePort={cfg.GamePort} public={cfg.PublicAddress}");
		if(cfg.GamePort != 10019 || cfg.ChannelPort != 7001) throw new InvalidDataException("Launcher v3 expects channelPort=7001 and gamePort=10019.");
        var ports=channelTable.Endpoints.Select(e=>e.Port).Append(cfg.GamePort).ToHashSet();
        if (ports.Contains(cfg.RelayPort) || ports.Contains(cfg.ChannelPort) || ports.Contains(AuthHttpHost.Port) ||
            cfg.RelayPort==cfg.ChannelPort || cfg.RelayPort==AuthHttpHost.Port)
            throw new InvalidDataException("Listener port conflict. For s100 select a separate relayPort outside game ports.");
        TcpListener channelListener = new TcpListener(bind, cfg.ChannelPort);
		channelListener.Start();
		int[] array = (from p in channelTable.Endpoints.Select((ChannelTable.ChanEndpoint e) => e.Port).Append(cfg.GamePort).Distinct()
			orderby p
			select p).ToArray();
		List<TcpListener> gameListeners = new List<TcpListener>();
		int[] array2 = array;
		foreach (int num2 in array2)
		{
			try
			{
				TcpListener tcpListener = new TcpListener(bind, num2);
				tcpListener.Start();
				gameListeners.Add(tcpListener);
			}
			catch (Exception ex)
			{
				throw new IOException($"Game listener {num2} unavailable; not ready.",ex);
			}
		}
		log.Write($"freshroot game listeners={gameListeners.Count} ports={string.Join(",", gameListeners.Select((TcpListener l) => ((IPEndPoint)l.LocalEndpoint).Port))}");
		channelTable.SetBoundGamePorts(gameListeners.Select(l => ((IPEndPoint)l.LocalEndpoint).Port));
		if (cfg.RelayPort == cfg.ChannelPort || array.Contains(cfg.RelayPort))
            throw new InvalidOperationException("Relay port must be separate from channel and game ports");
        TcpListener relayListener = new TcpListener(bind, cfg.RelayPort);
        relayListener.Start();
        log.Write($"freshroot native relay listening port={cfg.RelayPort}");
        
		log.Write("DIAG town-avatar-summary=dynamic-v4 initial-room-refresh=full-scene-ready actor-name=selected-character gifts=pvf-catalog-v1");
        
		CancellationTokenSource cts = new CancellationTokenSource();
		try
		{
			Console.CancelKeyPress += (object? _, ConsoleCancelEventArgs e) =>
			{
				e.Cancel = true;
				cts.Cancel();
			};
			ChannelServer channelServer = new ChannelServer(cfg, channelTable, log, (ChanDef _) => 0u);
			AuthPending pending = new AuthPending();
			GameServer game = new GameServer(cfg, charStore, log, pending, channelTable, new ChannelHandoff(log));
			game.StartAuctionBot(cts.Token);
			AuthHttpHost authHost = new AuthHttpHost(charStore, log, pending, game, cfg);
			authHost.Bind(bind); 
            Task task = authHost.RunAsync(cts.Token);
			GmApplication app = new GmApplication(charStore, game, log);
			GmPipeHost gmHost = new GmPipeHost(root, app, log);
			gmHost.Start();
			Task relayTask = game.RunRelayAsync(relayListener, cts.Token);
			Task task2 = channelServer.RunAsync(channelListener, cts.Token);
			Task[] second = gameListeners.Select((TcpListener l) => game.RunAsync(l, cts.Token)).ToArray();
            using var term = OperatingSystem.IsLinux() ? System.Runtime.InteropServices.PosixSignalRegistration.Create(
                System.Runtime.InteropServices.PosixSignal.SIGTERM, ctx=>{ctx.Cancel=true;cts.Cancel();}) : null;
            var running = new Task[] {task2,task,relayTask}.Concat(second).ToArray();
            bool shutdownFault=false;
            try
            {
                File.WriteAllText(ReadyPath(root), DateTimeOffset.UtcNow.ToUnixTimeSeconds().ToString());
                log.Write("freshroot ready");
                await Task.WhenAny(running);
                shutdownFault=!cts.IsCancellationRequested;
                if(shutdownFault)log.Write("shutdown: listener ended unexpectedly");
            }
            catch(Exception ex) { shutdownFault=true;log.Write("shutdown: "+ex.GetType().Name); }
            finally
            {
                // Stop accepting and revoke readiness before waiting for the
                // real handler tasks; keep server.lock for the whole drain.
                cts.Cancel();
                try { File.Delete(ReadyPath(root)); } catch { shutdownFault=true; }
            }
            return await FinishRuntimeAsync(log,charStore,game,channelServer,authHost,gmHost,cts,running,
                new[]{channelListener,relayListener}.Concat(gameListeners).ToArray(),shutdownFault);
		}
		finally
		{
			if (cts != null)
			{
				((IDisposable)cts).Dispose();
			}
		}
	}

    // Same orchestration is exercised on dynamically bound test listeners.
    // The enclosing RunAsync owns server.lock and readiness publication.
    internal static async Task<int> FinishRuntimeAsync(FileLog log,CharStore charStore,GameServer game,
        ChannelServer channelServer,AuthHttpHost authHost,GmPipeHost gmHost,CancellationTokenSource cts,
        Task[] running,TcpListener[] listeners,bool shutdownFault=false)
    {
        cts.Cancel();
        var gmDrain=gmHost.StopAsync();
        var accepting=Task.WhenAll(running);
        await WaitForShutdownAsync(accepting,log,"accept-loops");
        if(accepting.IsFaulted)shutdownFault=true;
        authHost.Stop();
        foreach(var listener in listeners)listener.Stop();
        // All accept loops are finished, so no new handlers are admitted.
        var connections=Task.WhenAll(game.DrainConnectionsAsync(),channelServer.DrainConnectionsAsync(),authHost.DrainConnectionsAsync(),gmDrain);
        await WaitForShutdownAsync(connections,log,"connections");
        if(connections.IsFaulted||game.LifecycleFaulted||channelServer.LifecycleFaulted||authHost.LifecycleFaulted||game.HasUnreleasedConnections)shutdownFault=true;
        // Existing raid-sale/duel timers may legally perform final settlement.
        // Wait for them (and the canceled auction bot) after all producers stop.
        var background=game.DrainBackgroundAsync();
        await WaitForShutdownAsync(background,log,"background");
        if(background.IsFaulted||game.LifecycleFaulted||charStore.PersistenceFaulted)shutdownFault=true;
        if(shutdownFault)
        {
            log.Write("freshroot stop completed with errors; persistence or lifecycle not fully confirmed");
            return 2;
        }
        log.Write("freshroot stopped");
        return 0;
    }

    // No timeout-based process termination. Report pending phases and keep
    // waiting for the actual task; the normal stop remains cooperative.
    private static async Task WaitForShutdownAsync(Task work,FileLog log,string phase)
    {
        while(!work.IsCompleted)
        {
            if(await Task.WhenAny(work,Task.Delay(TimeSpan.FromSeconds(5)))!=work)
                log.Write("shutdown pending phase="+phase);
        }
        try { await work; }
        catch(Exception ex) { log.Write("shutdown phase failed "+phase+" "+ex.GetType().Name); }
    }

	private static int Start(string root, FileLog log)
	{
		string processPath = Environment.ProcessPath;
		ProcessStartInfo startInfo = new ProcessStartInfo
		{
			FileName = "setsid",
			Arguments = $"\"{processPath}\" run --root \"{root}\"",
			UseShellExecute = false,
			RedirectStandardOutput = true,
			RedirectStandardError = true
		};
		try
		{
			log.Write("start spawned pid=" + (Process.Start(startInfo)?.Id.ToString() ?? "?"));
			return 0;
		}
		catch
		{
			Process.Start(new ProcessStartInfo
			{
				FileName = processPath,
				Arguments = "run --root \"" + root + "\"",
				UseShellExecute = false,
				RedirectStandardOutput = true,
				RedirectStandardError = true
			});
			log.Write("start spawned (no setsid fallback)");
			return 0;
		}
	}

	private static int Stop(string root, FileLog log)
	{
		string path = PidPath(root);
		if (!File.Exists(path))
		{
			log.Write("stop: no pid file");
			return 1;
		}
		if (!int.TryParse(File.ReadAllText(path).Trim(), out var result))
		{
			log.Write("stop: bad pid file");
			return 1;
		}
		try
		{
			Process.GetProcessById(result).Kill(entireProcessTree: true);
			log.Write("stop killed pid=" + result);
		}
		catch (Exception ex)
		{
			log.Write("stop: " + ex.Message);
			return 1;
		}
		try
		{
			File.Delete(path);
		}
		catch
		{
		}
		try
		{
			File.Delete(ReadyPath(root));
		}
		catch
		{
		}
		return 0;
	}

	private static int Status(string root, AppConfig cfg, FileLog log)
	{
		string path = PidPath(root);
		bool flag = false;
		if (File.Exists(path) && int.TryParse(File.ReadAllText(path).Trim(), out var result))
		{
			try
			{
				flag = !Process.GetProcessById(result).HasExited;
			}
			catch
			{
				flag = false;
			}
		}
		bool flag2 = File.Exists(ReadyPath(root));
		log.Write($"status alive={flag} ready={flag2} channelPort={cfg.ChannelPort} gamePort={cfg.GamePort} log={log.Path}");
		Console.WriteLine(JsonSerializer.Serialize(new
		{
			alive = flag,
			ready = flag2
		}));
		return (!flag) ? 1 : 0;
	}

	private static int Preflight(string root, AppConfig cfg, FileLog log)
	{
		int fails = 0;
		ChannelTable channelTable = ChannelTable.Load(Path.Combine(root, cfg.ChannelScriptPath), log);
		Check("config", ok: true, $"channel={cfg.ChannelPort} game={cfg.GamePort} public={cfg.PublicAddress}");
		Check("channel-script", channelTable.Channels.Count > 0, $"channels={channelTable.Channels.Count} endpoints={channelTable.Endpoints.Count}");
		Check("auth-port-free",PortFree(AuthHttpHost.Port),"port "+AuthHttpHost.Port);
        foreach(int p in channelTable.Endpoints.Select(x=>x.Port).Distinct().Where(p=>p!=cfg.GamePort))Check("endpoint-free",p!=cfg.RelayPort && PortFree(p),"port "+p);
        Check("channel-port-free", PortFree(cfg.ChannelPort), "port " + cfg.ChannelPort);
		Check("game-port-free", PortFree(cfg.GamePort), "port " + cfg.GamePort);
        Check("relay-port-free", PortFree(cfg.RelayPort), "port " + cfg.RelayPort);
		CharStore charStore = new CharStore(cfg, log, root);
		Check("storage", charStore.PostgresUp || Environment.GetEnvironmentVariable("ELF_STORE")!="postgres", "backend=" + charStore.Backend + (charStore.PostgresUp ? "" : " (file fallback active; initialize-db needs a real Postgres)"));
		return (fails != 0) ? 1 : 0;
		void Check(string name, bool ok, string detail)
		{
			log.Write($"preflight {name} {(ok ? "PASS" : "FAIL")} {detail}");
			if (!ok)
			{
				fails++;
			}
		}
	}

	private static bool PortFree(int port)
	{
		try
		{
			TcpListener tcpListener = new TcpListener(IPAddress.Any, port);
			tcpListener.Start();
			tcpListener.Stop();
			return true;
		}
		catch
		{
			return false;
		}
	}
}
