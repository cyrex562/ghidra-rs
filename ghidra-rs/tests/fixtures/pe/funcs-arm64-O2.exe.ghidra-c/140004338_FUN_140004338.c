
void FUN_140004338(undefined8 *param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

{
  longlong *plVar1;
  char cVar2;
  bool bVar3;
  longlong lVar4;
  
  plVar1 = (longlong *)(&DAT_14002f100 + ((ulonglong)param_1 & 0x1f0) * 8);
  do {
    lVar4 = *plVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar3) {
      *plVar1 = 1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || lVar4 != 0);
  *param_1 = param_3;
  param_1[1] = param_4;
  *plVar1 = 0;
  return;
}

