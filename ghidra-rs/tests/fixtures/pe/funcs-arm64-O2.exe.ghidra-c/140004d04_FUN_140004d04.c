
void FUN_140004d04(uint param_1,ulonglong param_2,longlong param_3)

{
  longlong *plVar1;
  char cVar2;
  bool bVar3;
  ulonglong uVar4;
  longlong lVar5;
  
  plVar1 = (longlong *)(&DAT_14002f100 + (param_2 >> 3 & 0x3f) * 0x40);
  do {
    lVar5 = *plVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar3) {
      *plVar1 = 1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || lVar5 != 0);
  if (param_1 != 0) {
    uVar4 = 0;
    do {
      *(undefined1 *)(param_2 + uVar4) = *(undefined1 *)(param_3 + uVar4);
      uVar4 = uVar4 + 1;
    } while (uVar4 < param_1);
  }
  *plVar1 = 0;
  return;
}

