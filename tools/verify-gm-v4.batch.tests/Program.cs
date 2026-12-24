using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using Elf.GmWeb.Planning;

int passed=0;
void Check(bool value,string detail)
{
    if (!value) throw new Exception("FAIL "+detail);
    passed++;
}
void Reject(Action action,string detail)
{
    try{action();}
    catch(InvalidDataException){passed++;return;}
    throw new Exception("FAIL accepted "+detail);
}

var request=Guid.NewGuid();
var first=new BatchGrantRecipient(101,"fixture-a");
var second=new BatchGrantRecipient(202,"fixture-b");
BatchGrantPlan Make(IEnumerable<BatchGrantRecipient> recipients,long id=1,int count=1,string reason="fixture-only") =>
    BatchGrantPlan.Prepare(request,recipients,id,count,reason);

var originalInput=new[]{second,first};
var plan=Make(originalInput,99,3," 测试原因 ");
Check(plan.Recipients.Select(x=>x.CharacterId).SequenceEqual(new[]{101,202}),"canonical target order");
Check(plan.TotalCount==6&&plan.Reason=="测试原因","bounded aggregate and normalized reason");
originalInput[0]=new BatchGrantRecipient(999,"wrong");
Check(plan.Recipients.Count==2&&plan.Recipients[1].CharacterId==202,"immutable snapshot");
Check(plan.Fingerprint.Length==64&&plan.Fingerprint.All(Uri.IsHexDigit),"versioned digest");
var replay=Make(new[]{first,second},99,3,"测试原因");
Check(replay.IsIdenticalReplayOf(plan)&&replay.Fingerprint==plan.Fingerprint,"same ID + reordered recipients + normalized reason");
Check(!Make(new[]{first,second},100,3,"测试原因").IsIdenticalReplayOf(plan),"different item conflicts");
Check(!Make(new[]{first,second},99,4,"测试原因").IsIdenticalReplayOf(plan),"different quantity conflicts");
Check(!Make(new[]{new BatchGrantRecipient(101,"wrong"),second},99,3,"测试原因").IsIdenticalReplayOf(plan),"different account conflicts");
Check(!Make(new[]{first,second},99,3,"different reason").IsIdenticalReplayOf(plan),"different reason conflicts");
Check(!BatchGrantPlan.Prepare(Guid.NewGuid(),new[]{first,second},99,3,"测试原因").IsIdenticalReplayOf(plan),"different request ID independent");
var max=Make(Enumerable.Range(1,20).Select(x=>new BatchGrantRecipient(x,"fixture")),int.MaxValue,1000);
Check(max.TotalCount==20000,"upper limit accepted");

Reject(()=>BatchGrantPlan.Prepare(Guid.Empty,new[]{first},1,1,"fixture"),"missing request ID");
Reject(()=>Make(Array.Empty<BatchGrantRecipient>()),"empty recipients");
Reject(()=>Make(new[]{first,first}),"duplicate character");
Reject(()=>Make(new[]{first,new BatchGrantRecipient(101,"other")}),"ambiguous ownership");
Reject(()=>Make(new[]{new BatchGrantRecipient(0,"fixture")}),"invalid character ID");
Reject(()=>Make(new[]{new BatchGrantRecipient(1,"")}),"empty account");
Reject(()=>Make(new[]{new BatchGrantRecipient(1," fixture")}),"ambiguous leading whitespace");
Reject(()=>Make(new[]{new BatchGrantRecipient(1,"test\naccount")}),"control characters in account");
Reject(()=>Make(new[]{new BatchGrantRecipient(1,new string('\ud800',1))}),"invalid Unicode");
Reject(()=>Make(Enumerable.Range(1,21).Select(x=>new BatchGrantRecipient(x,"fixture"))),"recipient count over limit");
Reject(()=>Make(Enumerable.Repeat(first,int.MaxValue)),"bounded enumeration");
Reject(()=>Make(new[]{first},0),"zero item");
Reject(()=>Make(new[]{first},long.MaxValue),"too large item");
Reject(()=>Make(new[]{first},count:0),"zero quantity");
Reject(()=>Make(new[]{first},count:1001),"quantity over limit");
Reject(()=>Make(new[]{first},reason:" "),"empty reason");
Reject(()=>Make(new[]{first},reason:"line\nbreak"),"control characters in reason");
Reject(()=>Make(new[]{first},reason:new string('x',121)),"reason over limit");
Reject(()=>Make(new[]{first},reason:new string('\ud800',1)),"invalid Unicode reason");
Console.WriteLine($"PASS {passed} isolated batch-plan syntax, explicit recipient limits and fingerprint checks. No route, mailbox, credentials, database or grant.");
