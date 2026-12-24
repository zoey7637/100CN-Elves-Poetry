using System.IO;
using System.Net.Security;
using System.Security.Cryptography.X509Certificates;
using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.Json;
using System.Threading;
using System.Threading.Tasks;

namespace FreshRoot;

public sealed partial class AuthHttpHost
{
	public const int Port = 5052;

	private const int MaxHeaderBytes = 16384;

	private const int MaxBodyBytes = 4096;

	private readonly CharStore _store;

	private readonly FileLog _log;

	private readonly AuthPending _pending;

	private TcpListener? _listener;
    private readonly LifecycleTasks _workers=new();
    internal int ActiveWorkers => _workers.ActiveCount;
    internal bool LifecycleFaulted => _workers.Faulted;
    internal Task DrainConnectionsAsync() => _workers.DrainAsync();

	private readonly GameServer? _game;

    private readonly bool launcherMaintenance;
    private readonly string launcherNotice;

    private object PublicHealth() => new {
        ok = true, registration = openRegistration && !launcherMaintenance,
        maintenance = launcherMaintenance, notice = launcherNotice,
        onlinePlayers = _game?.OnlineCharacterCount,
        // Capability, not a promise that maintenance/storage is currently available.
        passwordChange = _game?.SupportsPasswordChange(_store,_pending)==true
    };

    public AuthHttpHost(CharStore store, FileLog log, AuthPending pending, GameServer? game=null, AppConfig? config=null)
	{
		_store = store;
		_log = log;
		_pending = pending;
        _game=game;
        launcherMaintenance = config?.LauncherMaintenance == true;
        var notice = (config?.LauncherNotice ?? "").Trim();
        if (notice.Length > 512) notice = notice[..(char.IsHighSurrogate(notice[511]) ? 511 : 512)];
        launcherNotice = notice;
	}

	private SslStreamCertificateContext? tls;
    private readonly SemaphoreSlim slots = new(48);
    private readonly Dictionary<IPAddress,(int Attempts,long Minute)> limits = new();
    private readonly object registration=new();
    private bool openRegistration;
    public void Bind(IPAddress ip)
    {
        string? dir=Environment.GetEnvironmentVariable("CREDENTIALS_DIRECTORY");
        openRegistration=IPAddress.IsLoopback(ip)||Environment.GetEnvironmentVariable("ELF_REGISTER")=="1";
        if (!IPAddress.IsLoopback(ip) || Environment.GetEnvironmentVariable("ELF_TLS")=="1")
        {
            dir??=Environment.GetEnvironmentVariable("ELF_TLS_DIR")??throw new InvalidOperationException("Remote authentication requires TLS certificate and key.");
            var full=Path.Combine(dir,"fullchain.pem");
            var leaf=X509Certificate2.CreateFromPemFile(full,Path.Combine(dir,"privkey.pem"));
            if(leaf.NotBefore>DateTime.Now || leaf.NotAfter<=DateTime.Now)throw new InvalidDataException("Certificate expired or not yet valid");
            if(OperatingSystem.IsWindows())leaf=X509CertificateLoader.LoadPkcs12(leaf.Export(X509ContentType.Pkcs12),(string?)null,X509KeyStorageFlags.DefaultKeySet);
            var chain=new X509Certificate2Collection();
            chain.ImportFromPemFile(full);
            tls=SslStreamCertificateContext.Create(leaf,chain,offline:true);
        }
        _listener=new TcpListener(ip,Port);
        _listener.Start();
        _log.Write($"auth listening {ip}:{Port} tls={tls!=null} registration={openRegistration}");
    }
    private bool Allow(IPAddress ip)
    {
        lock(limits){
            long now=Environment.TickCount64/60000;
            if(!limits.TryGetValue(ip,out var state)||state.Minute!=now){
                if(limits.Count>=4096){
                    foreach(var old in limits.Where(x=>x.Value.Minute!=now).Select(x=>x.Key).ToArray()) limits.Remove(old);
                    if(limits.Count>=4096)return false;
                }
                state=(0,now);
            }
            if(state.Attempts>=15)return false;
            limits[ip]=(state.Attempts+1,now);return true;
        }
    }
    public async Task RunAsync(CancellationToken ct)
    {
        if(_listener==null)throw new InvalidOperationException("Auth listener not bound");
        try
        {
            while (!ct.IsCancellationRequested)
			{
				TcpClient client;
				try
				{
					client = await _listener.AcceptTcpClientAsync(ct);
				}
				catch (OperationCanceledException)
				{
					break;
				}
				catch (ObjectDisposedException)
				{
					break;
				}
				if(!slots.Wait(0)){client.Dispose(); continue;}
                _workers.Track(LimitedAsync(client,ct));
			}
		}
		catch (Exception ex4)
		{
			_log.Write("DIAG auth-http loop error: " + ex4.Message);
		}
		finally
		{
			try
			{
				_listener.Stop();
			}
			catch
			{
			}
		}
	}

	public void Stop()
	{
		try
		{
			_listener?.Stop();
		}
		catch
		{
		}
	}

	private async Task LimitedAsync(TcpClient client,CancellationToken ct)
    {
        try{
            using var budget=CancellationTokenSource.CreateLinkedTokenSource(ct);
            budget.CancelAfter(TimeSpan.FromSeconds(12));
            await HandleAsync(client,budget.Token);
        } catch(Exception ex){_log.Write("auth connection: "+ex.GetType().Name);}
        finally{slots.Release();}
    }

    private async Task HandleAsync(TcpClient client, CancellationToken ct)
	{
		using (client)
		{
			using Stream stream = tls==null ? client.GetStream() : new SslStream(client.GetStream(),false);
            if(stream is SslStream ssl)await ssl.AuthenticateAsServerAsync(new SslServerAuthenticationOptions{ServerCertificateContext=tls},ct);
			_ = 2;
			try
			{
				(string, string, byte[])? tuple = await ReadHttpRequestAsync(stream, ct);
				if (!tuple.HasValue)
				{
					return;
				}
				var (text, text2, body) = tuple.Value;
				if(text=="GET" && text2=="/health"){await WriteJsonAsync(stream,200,PublicHealth(),ct);return;}
                if (_game!=null && text2=="/workshop" && client.Client.RemoteEndPoint is IPEndPoint peer && IPAddress.IsLoopback(peer.Address))
                {
                    await WorkshopRequestAsync(stream,text,body,ct);
                    return;
                }
                bool changePassword=text2=="/auth/change-password" &&
                    _game?.SupportsPasswordChange(_store,_pending)==true;
                if (text != "POST" || (text2 != "/auth/login" && text2 != "/auth/register" && !changePassword))
				{
					await WriteJsonAsync(stream, 404, new
					{
						ok = false,
						error = "not found"
					}, ct);
					return;
				}
				if (launcherMaintenance) {
                    if(changePassword){await WriteJsonAsync(stream,503,PasswordFailure("maintenance","Server maintenance."),ct);return;}
                    await WriteJsonAsync(stream,503,new { ok=false, error="Server maintenance" },ct);
                    return;
                }
                if(client.Client.RemoteEndPoint is not IPEndPoint addr || !Allow(addr.Address)){
                    if(changePassword){await WriteJsonAsync(stream,429,PasswordFailure("rate_limited","Too many authentication attempts; wait and try again."),ct);return;}
                    await WriteJsonAsync(stream,429,new{ok=false,error="请求频繁，请一分钟后重试"},ct);return;
                }
                if(changePassword)
                {
                    // Password change may only travel over the same authenticated
                    // transport: validated TLS or the literal local loopback.
                    if(stream is not SslStream && !IPAddress.IsLoopback(addr.Address))
                    {
                        await WriteJsonAsync(stream,403,PasswordFailure("secure_transport_required","Secure authentication connection required."),ct);
                        return;
                    }
                    await ChangePasswordRequestAsync(stream,body,ct);
                    return;
                }
                int status;
				object payload;
				if (text2 == "/auth/register")
				{
					if(!openRegistration){await WriteJsonAsync(stream,403,new{ok=false,error="注册已关闭，请联系管理员"},ct);return;}
                    try { lock(registration) (status,payload)=Register(body); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Npgsql.NpgsqlException or TimeoutException) {
                        _log.Write("auth registration storage unavailable");
                        (status,payload)=(503,new {ok=false,error="Credential storage unavailable"});
                    }
				}
				else
				{
                    try { (status,payload)=Login(body,client.Client); }
                    catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or Npgsql.NpgsqlException or TimeoutException) {
                        _log.Write("auth login storage unavailable");
                        (status,payload)=(503,new {ok=false,error="Credential storage unavailable"});
                    }
				}
				await WriteJsonAsync(stream, status, payload, ct);
			}
			catch (Exception ex)
			{
				_log.Write("DIAG auth-http handler error: " + ex.Message);
			}
		}
	}

	private (int Status, object Payload) Register(byte[] body)
	{
		var (text, password, _, text2) = ParseCredentials(body);
		if (text2 != null)
		{
			return (Status: 400, Payload: new
			{
				ok = false,
				error = text2
			});
		}
		if(password.Length<10)return (400,new{ok=false,error="密码至少需要 10 位"});
        if (!_store.CreateAccount(text,password))
		{
			_log.Write("DIAG auth-register account=" + text + " result=already-exists");
			return (Status: 409, Payload: new
			{
				ok = false,
				error = "账号已存在，请直接登录"
			});
		}
        _log.Write("DIAG auth-register account=" + text + " result=created");
		return (Status: 200, Payload: new
		{
			ok = true,
			account = text
		});
	}

	private (int Status, object Payload) Login(byte[] body, Socket connection)
	{
		var (text, password, mac, text2) = ParseCredentials(body);
		if (text2 != null)
		{
			return (Status: 400, Payload: new
			{
				ok = false,
				error = text2
			});
		}
		if (AuthPending.NormalizeMac(mac).Length == 0)
		{
			_log.Write("DIAG auth-login account=" + text + " result=missing-mac");
			return (Status: 400, Payload: new
			{
				ok = false,
				error = "需要本机 MAC，请更新登录器"
			});
		}
        var grant=_store.VerifyCredential(text,password);
        if (grant==null)
        {
            _log.Write("DIAG auth-login rejected");
            return (401,new {ok=false,error="Invalid credentials or account unavailable"});
        }
		_log.Write("auth verified");
		var launcher = LocalLaunch.Peer(connection);
		string remoteIp = "";
		try
		{
			if (connection.RemoteEndPoint is IPEndPoint endpoint) remoteIp = endpoint.Address.ToString();
		}
		catch
		{
		}
		_pending.SetVerifiedRevision(text,mac,launcher,grant.CredentialRevision,remoteIp);
		if (launcher != null) _log.Write($"DIAG verified-launcher name={launcher.Name} pid={launcher.Id}");
		if (remoteIp.Length != 0) _log.Write($"DIAG auth-login-source account={text} remote={AuthPending.NormalizeIp(remoteIp)}");
		return (Status: 200, Payload: new
		{
			ok = true,
			account = text
		});
	}

	private static (string Account, string Password, string Mac, string? Error) ParseCredentials(byte[] body)
	{
		string item = "";
		string text2;
		string text;
		try
		{
			using JsonDocument jsonDocument = JsonDocument.Parse(body);
			JsonElement rootElement = jsonDocument.RootElement;
			text = ((rootElement.TryGetProperty("account", out var value) && value.ValueKind == JsonValueKind.String) ? (value.GetString() ?? "") : "");
			text2 = ((rootElement.TryGetProperty("password", out var value2) && value2.ValueKind == JsonValueKind.String) ? (value2.GetString() ?? "") : "");
			item = ((rootElement.TryGetProperty("mac", out var value3) && value3.ValueKind == JsonValueKind.String) ? (value3.GetString() ?? "") : "");
		}
		catch (Exception)
		{
			return (Account: "", Password: "", Mac: "", Error: "bad json");
		}
		text = text.Trim();
		if (text.Length < 1 || text.Length > 30 || text.Any((char c) => c < '!' || c > '~'))
		{
			return (Account: "", Password: "", Mac: "", Error: "bad account");
		}
		if (string.IsNullOrEmpty(text2) || text2.Length > 64)
		{
			return (Account: "", Password: "", Mac: "", Error: "password required");
		}
		return (Account: text, Password: text2, Mac: item, Error: null);
	}

	private static async Task<(string Method, string Path, byte[] Body)?> ReadHttpRequestAsync(Stream stream, CancellationToken ct)
	{
		List<byte> raw = new List<byte>();
		byte[] tmp = new byte[4096];
		int num;
		for (num = -1; num < 0; num = FindDoubleCrlf(raw))
		{
			if (raw.Count > 16384)
			{
				return null;
			}
			int num2 = await stream.ReadAsync(tmp, ct);
			if (num2 == 0)
			{
				return null;
			}
			raw.AddRange(new ArraySegment<byte>(tmp, 0, num2));
		}
		int bodyStart = num + 4;
		string text = Encoding.ASCII.GetString(raw.ToArray(), 0, num);
		string[] firstLine = text.Split(new string[1] { "\r\n" }, StringSplitOptions.None)[0].Split(' ');
		if (firstLine.Length < 2)
		{
			return null;
		}
		int contentLength = 0;
		foreach (string item2 in text.Split(new string[1] { "\r\n" }, StringSplitOptions.None).Skip(1))
		{
			int num3 = item2.IndexOf(':');
			if (num3 > 0 && item2.Substring(0, num3).Trim().Equals("Content-Length", StringComparison.OrdinalIgnoreCase))
			{
				int.TryParse(item2.Substring(num3 + 1).Trim(), out contentLength);
			}
		}
		if (contentLength < 0 || contentLength > 4096)
		{
			return null;
		}
		while (raw.Count - bodyStart < contentLength)
		{
			int num4 = await stream.ReadAsync(tmp, ct);
			if (num4 == 0)
			{
				return null;
			}
			raw.AddRange(new ArraySegment<byte>(tmp, 0, num4));
		}
		byte[] item = raw.Skip(bodyStart).Take(contentLength).ToArray();
		return (firstLine[0], firstLine[1], item);
	}

	private static int FindDoubleCrlf(List<byte> buf)
	{
		for (int i = 0; i + 3 < buf.Count; i++)
		{
			if (buf[i] == 13 && buf[i + 1] == 10 && buf[i + 2] == 13 && buf[i + 3] == 10)
			{
				return i;
			}
		}
		return -1;
	}

	private static async Task WriteJsonAsync(Stream stream, int status, object payload, CancellationToken ct)
	{
		string s = JsonSerializer.Serialize(payload);
		byte[] body = Encoding.UTF8.GetBytes(s);
		string value = status switch
		{
			200 => "OK", 
			400 => "Bad Request", 
			401 => "Unauthorized", 
			503=>"Service Unavailable",403=>"Forbidden",409=>"Conflict",429=>"Too Many Requests",404 => "Not Found",
			_ => "OK", 
		};
		string s2 = $"HTTP/1.1 {status} {value}\r\nCache-Control: no-store\r\nContent-Type: application/json\r\nContent-Length: {body.Length}\r\nConnection: close\r\n\r\n";
		await stream.WriteAsync(Encoding.ASCII.GetBytes(s2), ct);
		await stream.WriteAsync(body, ct);
	}
}
