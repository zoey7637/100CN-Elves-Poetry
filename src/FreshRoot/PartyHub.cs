using System;
using System.Collections.Generic;
using System.Linq;

namespace FreshRoot;

public sealed class PartyHub
{
	private readonly object _gate = new object();

	private readonly Dictionary<uint, List<(string Account, uint CharId)>> _parties = new Dictionary<uint, List<(string, uint)>>();

    // On-wire party IDs are U16; zero, 9999 (removal), and 65535
    // (no-party) are not active IDs. Each allocation also has a private
    // incarnation that cannot be inferred from its reused wire number.
    private const uint MaxPartyId=ushort.MaxValue-1,RemovalSentinel=9999;
    private readonly uint _maximumPartyId,_usablePartyIds;
    public PartyHub():this(MaxPartyId){}
    // Small internal range for testing actual exhaustion without tens of
    // thousands of parties. Production always uses the full U16 range.
    internal PartyHub(uint maximumPartyId)
    {
        if(maximumPartyId==0||maximumPartyId>MaxPartyId)throw new ArgumentOutOfRangeException(nameof(maximumPartyId));
        _maximumPartyId=maximumPartyId;
        _usablePartyIds=maximumPartyId-(maximumPartyId>=RemovalSentinel?1u:0u);
    }
    private readonly Dictionary<uint,Guid> _incarnations=new();
	private uint _nextId = 1u;

	private readonly Dictionary<uint, int> _lootNext = new Dictionary<uint, int>();

	private readonly Dictionary<uint, int> _capacities = new Dictionary<uint, int>();

	// Party capacity (op9 [13]/[54]): set at creation from the create request
	// (special party body[tail], ordinary party body[2]==4). Default 4 when
	// unset (ordinary parties; parties created before this fix).
	public void SetCapacity(uint partyId, int capacity)
	{
		lock (_gate)
		{
			if (_parties.TryGetValue(partyId,out var members))
				_capacities[partyId] = Math.Max(members.Count,Math.Clamp(capacity, 1, 4));
		}
	}

	public int Capacity(uint partyId)
	{
		lock (_gate)
		{
			return _capacities.TryGetValue(partyId, out var c) ? c : 4;
		}
	}

    private static bool ValidMember(string account,uint charId) =>
        !string.IsNullOrWhiteSpace(account)&&charId>0&&charId<=ushort.MaxValue;

    private bool TryCreateParty(out uint id)
    {
        id=0;
        if((uint)_parties.Count>=_usablePartyIds)return false;
        // Bound the search; never replace a live party or alias a sentinel.
        for(uint i=0;i<_maximumPartyId;i++)
        {
            if(_nextId==0||_nextId>_maximumPartyId)_nextId=1;
            uint candidate=_nextId++;
            if(candidate==RemovalSentinel||_parties.ContainsKey(candidate))continue;
            _parties[candidate]=new();_lootNext[candidate]=0;
            _incarnations[candidate]=Guid.NewGuid();id=candidate;return true;
        }
        return false;
    }

    internal Guid Incarnation(uint partyId)
    {
        lock(_gate)return _incarnations.GetValueOrDefault(partyId);
    }

    internal bool ContainsPair(uint partyId,Guid incarnation,string first,uint firstId,string second,uint secondId)
    {
        lock(_gate)
            return incarnation!=Guid.Empty&&_incarnations.GetValueOrDefault(partyId)==incarnation&&
                _parties.TryGetValue(partyId,out var list)&&list.Contains((first,firstId))&&list.Contains((second,secondId));
    }

    // Return success only for an exact seat in an existing party, or for a
    // genuinely new solo party. A stale nonzero ID cannot create a new party.
    public bool TryJoin(uint partyId,string account,uint charId,out uint joined,out List<(string,uint)> members)
    {
        lock(_gate)
        {
            joined=0;members=new();
            if(!ValidMember(account,charId))return false;
            if(partyId==0&&!TryCreateParty(out partyId))return false;
            if(!_parties.TryGetValue(partyId,out var list))return false;
            if(!list.Contains((account,charId)))
            {
                if(list.Any(m=>m.Account==account||m.CharId==charId)||list.Count>=Capacity(partyId))return false;
                list.Add((account,charId));
            }
            joined=partyId;members=list.ToList();return true;
        }
    }

    // Compatibility for solo creation and existing fixtures; failed joins
    // deliberately return zero, not an unrelated party ID.
    public (uint PartyId,List<(string,uint)> Members) Join(uint partyId,string account,uint charId) =>
        TryJoin(partyId,account,charId,out uint joined,out var members)?(joined,members):(0u,new());

    internal bool TryAcceptInvitation(uint partyId,Guid incarnation,string leader,uint leaderId,string applicant,uint applicantId,
        out uint joined,out List<(string,uint)> members)
    {
        lock(_gate)
        {
            joined=0;members=new();
            if(!ValidMember(leader,leaderId)||!ValidMember(applicant,applicantId)||leader==applicant||leaderId==applicantId)return false;
            if(partyId==0)
            {
                if(incarnation!=Guid.Empty||!TryCreateParty(out partyId))return false;
                _parties[partyId].Add((leader,leaderId));
            }
            else if(incarnation==Guid.Empty||_incarnations.GetValueOrDefault(partyId)!=incarnation||
                !_parties.TryGetValue(partyId,out var roster)||roster.Count==0||roster[0]!=(leader,leaderId)||
                roster.Count>=Capacity(partyId)||roster.Any(m=>m.Account==applicant||m.CharId==applicantId))return false;
            _parties[partyId].Add((applicant,applicantId));
            joined=partyId;members=_parties[partyId].ToList();return true;
        }
    }

    // Atomically transfer an exact role between raid squads. Validate target
    // before removing the old seat; a rejected move leaves both squads intact.
    internal bool TryMoveSeat(uint oldParty,uint nextParty,bool hasDestination,string account,uint charId,out uint joined)
    {
        lock(_gate)
        {
            joined=oldParty;
            if(!ValidMember(account,charId)||(oldParty!=0&&
                (!_parties.TryGetValue(oldParty,out var old)||!old.Contains((account,charId)))))return false;
            if(hasDestination&&nextParty!=0)
            {
                if(!_parties.TryGetValue(nextParty,out var next))return false;
                if(nextParty==oldParty)return true;
                if(next.Count>=Capacity(nextParty)||next.Any(m=>m.Account==account||m.CharId==charId))return false;
            }
            // New squad allocation may fail at exhaustion. Keep the old
            // exact seat intact until we know the destination exists.
            if(hasDestination&&nextParty==0&&!TryCreateParty(out nextParty))return false;
            if(oldParty!=0)TryLeave(oldParty,account,charId,out _);
            joined=0;
            if(!hasDestination)return true;
            _parties[nextParty].Add((account,charId));joined=nextParty;return true;
        }
    }

    internal bool RestoreSeat(uint partyId, string account, uint charId, Dictionary<int,int> order)
    {
        lock (_gate)
        {
            if (!ValidMember(account,charId)||!_parties.TryGetValue(partyId, out var list) || list.Count == 0 || list.Count >= Capacity(partyId) ||
                !order.TryGetValue((int)charId, out int position) ||
                list.Any(m => m.Account == account || m.CharId == charId || !order.ContainsKey((int)m.CharId)))
                return false;
            int next = list.FindIndex(m => order[(int)m.CharId] > position);
            list.Insert(next < 0 ? list.Count : next, (account, charId));
            return true;
        }
    }

    public bool TryLeave(uint partyId,string account,uint charId,out List<(string,uint)> remaining)
    {
        lock(_gate)
        {
            remaining=new();
            if(!_parties.TryGetValue(partyId,out var list))return false;
            bool removed=list.Remove((account,charId));
            remaining=list.ToList();
            if(removed&&list.Count==0)
            {
                _parties.Remove(partyId);_lootNext.Remove(partyId);_capacities.Remove(partyId);_incarnations.Remove(partyId);
            }
            return removed;
        }
    }

	public List<(string, uint)> Members(uint partyId)
	{
		lock (_gate)
		{
			List<(string, uint)> value;
			return _parties.TryGetValue(partyId, out value) ? value.ToList() : new List<(string, uint)>();
		}
	}

	public int NextLootIndex(uint partyId)
	{
		lock (_gate)
		{
			if (!_lootNext.TryGetValue(partyId, out var value))
			{
				return 0;
			}
			int val = ((!_parties.TryGetValue(partyId, out List<(string, uint)> value2)) ? 1 : value2.Count);
			_lootNext[partyId] = (value + 1) % Math.Max(1, val);
			return value % Math.Max(1, val);
		}
	}
}
