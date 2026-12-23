
undefined8 FUN_180005338(uint param_1,char *param_2,char *param_3,longlong param_4)

{
  longlong *plVar1;
  char cVar2;
  bool bVar3;
  ulonglong uVar4;
  longlong lVar5;
  char *pcVar6;
  ulonglong uVar7;
  char *pcVar8;
  
  plVar1 = (longlong *)(&DAT_18002f140 + ((ulonglong)param_2 >> 3 & 0x3f) * 0x40);
  do {
    lVar5 = *plVar1;
    cVar2 = '\x01';
    bVar3 = (bool)ExclusiveMonitorPass(plVar1,0x10);
    if (bVar3) {
      *plVar1 = 1;
      cVar2 = ExclusiveMonitorsStatus();
    }
  } while (cVar2 != '\0' || lVar5 != 0);
  uVar4 = (ulonglong)param_1;
  if (param_1 != 0) {
    pcVar6 = param_2;
    pcVar8 = param_3;
    uVar7 = uVar4;
    do {
      if (*pcVar8 != *pcVar6) {
        if (uVar4 != 0) {
          uVar7 = 0;
          do {
            param_3[uVar7] = param_2[uVar7];
            uVar7 = uVar7 + 1;
          } while (uVar7 < uVar4);
        }
        *plVar1 = 0;
        return 0;
      }
      uVar7 = uVar7 - 1;
      pcVar6 = pcVar6 + 1;
      pcVar8 = pcVar8 + 1;
    } while (uVar7 != 0);
  }
  if (uVar4 != 0) {
    uVar7 = 0;
    do {
      param_2[uVar7] = *(char *)(param_4 + uVar7);
      uVar7 = uVar7 + 1;
    } while (uVar7 < uVar4);
  }
  *plVar1 = 0;
  return 1;
}

