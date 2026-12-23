
ulonglong FUN_180004cc4(ulonglong *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4)

{
  longlong *plVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  ulonglong uVar4;
  char cVar5;
  bool bVar6;
  ulonglong uVar7;
  longlong lVar8;
  
  plVar1 = (longlong *)(&DAT_18002f140 + ((ulonglong)param_1 & 0x1f0) * 8);
  do {
    lVar8 = *plVar1;
    cVar5 = '\x01';
    bVar6 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar6) {
      *plVar1 = 1;
      cVar5 = ExclusiveMonitorsStatus();
    }
  } while (cVar5 != '\0' || lVar8 != 0);
  uVar3 = *param_1;
  uVar4 = ~param_1[1];
  uVar2 = param_1[1];
  uVar7 = uVar3;
  if (CARRY8(param_4,uVar4) || CARRY8(param_4 + uVar4,(ulonglong)(uVar3 <= param_3))) {
    uVar2 = param_4;
    uVar7 = param_3;
  }
  *param_1 = uVar7;
  param_1[1] = uVar2;
  *plVar1 = 0;
  return uVar3;
}

