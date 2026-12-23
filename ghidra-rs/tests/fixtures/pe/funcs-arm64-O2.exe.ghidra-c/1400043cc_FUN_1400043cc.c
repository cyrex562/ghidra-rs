
undefined1  [16] FUN_1400043cc(undefined1 (*param_1) [16])

{
  longlong *plVar1;
  char cVar2;
  bool bVar3;
  undefined1 auVar4 [16];
  longlong lVar5;
  
  plVar1 = (longlong *)(&DAT_14002f100 + ((ulonglong)param_1 & 0x1f0) * 8);
  do {
    lVar5 = *plVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar3) {
      *plVar1 = 1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || lVar5 != 0);
  auVar4 = *param_1;
  *plVar1 = 0;
  return auVar4;
}

