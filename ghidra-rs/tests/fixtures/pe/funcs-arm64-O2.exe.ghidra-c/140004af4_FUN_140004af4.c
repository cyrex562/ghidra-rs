
ulonglong FUN_140004af4(ulonglong *param_1,undefined8 param_2,ulonglong param_3,longlong param_4)

{
  longlong *plVar1;
  ulonglong uVar2;
  char cVar3;
  bool bVar4;
  longlong lVar5;
  
  plVar1 = (longlong *)(&DAT_14002f100 + ((ulonglong)param_1 & 0x1f0) * 8);
  do {
    lVar5 = *plVar1;
    cVar3 = '\x01';
    bVar4 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar4) {
      *plVar1 = 1;
      cVar3 = ExclusiveMonitorsStatus();
    }
  } while (cVar3 != '\0' || lVar5 != 0);
  uVar2 = *param_1;
  *param_1 = uVar2 + param_3;
  param_1[1] = param_1[1] + param_4 + (ulonglong)CARRY8(uVar2,param_3);
  *plVar1 = 0;
  return uVar2;
}

