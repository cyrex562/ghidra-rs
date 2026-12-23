
ulonglong FUN_140004460(ulonglong *param_1,undefined8 param_2,ulonglong param_3,ulonglong param_4)

{
  longlong *plVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  char cVar4;
  bool bVar5;
  ulonglong uVar6;
  longlong lVar7;
  
  plVar1 = (longlong *)(&DAT_14002f100 + ((ulonglong)param_1 & 0x1f0) * 8);
  do {
    lVar7 = *plVar1;
    cVar4 = '\x01';
    bVar5 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar5) {
      *plVar1 = 1;
      cVar4 = ExclusiveMonitorsStatus();
    }
  } while (cVar4 != '\0' || lVar7 != 0);
  uVar2 = *param_1;
  uVar3 = param_1[1];
  uVar6 = uVar2;
  if (CARRY8(uVar3,~param_4) || CARRY8(uVar3 + ~param_4,(ulonglong)(param_3 <= uVar2))) {
    uVar3 = param_4;
    uVar6 = param_3;
  }
  *param_1 = uVar6;
  param_1[1] = uVar3;
  *plVar1 = 0;
  return uVar2;
}

