
void FUN_1800053ec(uint param_1,ulonglong param_2,longlong param_3,longlong param_4)

{
  longlong *plVar1;
  char cVar2;
  bool bVar3;
  ulonglong uVar4;
  longlong lVar5;
  ulonglong uVar6;
  
  plVar1 = (longlong *)(&DAT_18002f140 + (param_2 >> 3 & 0x3f) * 0x40);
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
    uVar6 = 0;
    uVar4 = (ulonglong)param_1;
    do {
      *(undefined1 *)(param_4 + uVar6) = *(undefined1 *)(param_2 + uVar6);
      uVar6 = uVar6 + 1;
    } while (uVar6 < uVar4);
    if (uVar4 != 0) {
      uVar6 = 0;
      do {
        *(undefined1 *)(param_2 + uVar6) = *(undefined1 *)(param_3 + uVar6);
        uVar6 = uVar6 + 1;
      } while (uVar6 < uVar4);
    }
  }
  *plVar1 = 0;
  return;
}

