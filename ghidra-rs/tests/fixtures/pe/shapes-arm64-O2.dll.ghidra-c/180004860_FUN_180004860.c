
bool FUN_180004860(longlong *param_1,longlong *param_2,longlong param_3,longlong param_4)

{
  longlong *plVar1;
  longlong lVar2;
  longlong lVar3;
  longlong lVar4;
  char cVar5;
  bool bVar6;
  longlong lVar7;
  
  plVar1 = (longlong *)(&DAT_18002f140 + ((ulonglong)param_1 & 0x1f0) * 8);
  do {
    lVar7 = *plVar1;
    cVar5 = '\x01';
    bVar6 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar6) {
      *plVar1 = 1;
      cVar5 = ExclusiveMonitorsStatus();
    }
  } while (cVar5 != '\0' || lVar7 != 0);
  lVar7 = *param_2;
  lVar3 = param_2[1];
  lVar2 = *param_1;
  lVar4 = param_1[1];
  if (lVar4 != lVar3 || lVar2 != lVar7) {
    *param_2 = lVar2;
    param_2[1] = lVar4;
  }
  else {
    *param_1 = param_3;
    param_1[1] = param_4;
  }
  *plVar1 = 0;
  return lVar4 == lVar3 && lVar2 == lVar7;
}

