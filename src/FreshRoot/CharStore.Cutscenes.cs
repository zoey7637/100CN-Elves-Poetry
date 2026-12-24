using System;
using System.Collections.Generic;
using System.Linq;
using System.Text.Json;
using System.Text.Json.Nodes;

namespace FreshRoot;
public sealed partial class CharStore
{
    public static byte[] GetWatchedCutscenes(CharRow row)
    {
        using var doc=JsonDocument.Parse(row.StateJson);
        return doc.RootElement.TryGetProperty("watched_cutscenes",out var value)
            ?value.EnumerateArray().Select(v=>v.GetByte()).Distinct().Order().ToArray():Array.Empty<byte>();
    }
    public static byte[] EntryCutsceneFlags(CharRow row)
    {
        // Recorded C143 flags are not login story-restoration keys.
        // Keep history separate; never invent tutorial/story progress from level.
        return GetWatchedCutscenes(row);
    }
    public CharRow MarkCutsceneSeen(CharRow expected,byte key)
    {
        var seen=GetWatchedCutscenes(expected);if(seen.Contains(key))return expected;
        var state=JsonNode.Parse(expected.StateJson)!.AsObject();state["watched_cutscenes"]=JsonSerializer.SerializeToNode(seen.Append(key).Order().Select(k=>(int)k).ToArray());
        return CommitCharacterState(expected,state.ToJsonString());
    }
    public byte[] GetAccountTutorialFlags(string accountId)
    {
        lock (_gate)
        {
            if (accountId.Length == 0) return Array.Empty<byte>();
            if (_file.AccountTutorialFlags.TryGetValue(accountId, out var flags))
                return flags.Where(f => f < 16).Distinct().Order().ToArray();
            return Array.Empty<byte>();
        }
    }
    public bool SetAccountFlag(string accountId, byte flag)
    {
        if (accountId.Length == 0 || flag >= 16) return false;
        lock (_gate)
        {
            bool had=_file.AccountTutorialFlags.TryGetValue(accountId,out var prior);
            var flags=had?new List<byte>(prior):new List<byte>();
            if (flags.Contains(flag)) return false;
            flags.Add(flag);
            flags.Sort();
            _file.AccountTutorialFlags[accountId]=flags;
            try { SaveFile();return true; }
            catch { if(had)_file.AccountTutorialFlags[accountId]=prior;else _file.AccountTutorialFlags.Remove(accountId);throw; }
        }
    }
    public static byte[] AccountTutorialFlagsPacket(byte[] flags)
    {
        var list = flags.Where(f => f < 16).Distinct().Order().ToArray();
        var body = new byte[1 + list.Length];
        body[0] = (byte)list.Length;
        Array.Copy(list, 0, body, 1, list.Length);
        return body;
    }
}


