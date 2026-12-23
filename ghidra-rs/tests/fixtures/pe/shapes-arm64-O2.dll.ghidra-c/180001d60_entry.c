
/* WARNING: Removing unreachable block (ram,0x000180001e88) */

undefined8
entry(undefined8 param_1,uint param_2,ulonglong param_3,longlong param_4,longlong param_5,
     undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  char cVar1;
  bool bVar2;
  code *pcVar3;
  undefined8 uVar4;
  undefined8 extraout_x1;
  undefined8 extraout_x1_00;
  longlong extraout_x18;
  longlong lVar5;
  
  if (param_2 == 1) {
    DAT_18002f094 = 0;
    DAT_18002f068 = 1;
  }
  else {
    if ((param_2 == 0) && (DAT_18002f0e4 < 1)) {
      DAT_18002f068 = 0xffffffff;
      return 0;
    }
    DAT_18002f068 = param_2;
    if (param_2 != 2) goto LAB_180001ddc;
  }
  uVar4 = _CRT_INIT(param_1,(ulonglong)param_2,param_3,param_4,param_5,param_6,param_7,param_8);
  if ((int)uVar4 == 0) {
    DAT_18002f068 = 0xffffffff;
    return uVar4;
  }
LAB_180001ddc:
  uVar4 = FUN_180001f28();
  if ((param_2 != 1) || ((int)uVar4 != 0)) {
    if ((param_2 == 3) || (param_2 == 0)) {
      uVar4 = _CRT_INIT(param_1,(ulonglong)param_2,param_3,param_4,param_5,param_6,param_7,param_8);
      DAT_18002f068 = 0xffffffff;
      return uVar4;
    }
    DAT_18002f068 = 0xffffffff;
    return uVar4;
  }
  FUN_180001f28();
  if (DAT_18002f0e4 < 1) {
    DAT_18002f068 = 0xffffffff;
    return 0;
  }
  lVar5 = *(longlong *)(extraout_x18 + 8);
  do {
    uVar4 = extraout_x1;
    if (DAT_18002f0d8 != 0) {
      ClearExclusiveLocal();
      DAT_18002f0e4 = DAT_18002f0e4 + -1;
      while (bVar2 = false, lVar5 != DAT_18002f0d8) {
        Sleep(1000);
        while (uVar4 = extraout_x1_00, DAT_18002f0d8 == 0) {
          cVar1 = '\x01';
          bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
          if (bVar2) {
            cVar1 = ExclusiveMonitorsStatus();
            DAT_18002f0d8 = lVar5;
          }
          if (cVar1 == '\0') {
            bVar2 = true;
            goto LAB_180001eb8;
          }
        }
        ClearExclusiveLocal();
      }
      goto LAB_180001eb8;
    }
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
    if (bVar2) {
      cVar1 = ExclusiveMonitorsStatus();
      DAT_18002f0d8 = lVar5;
    }
  } while (cVar1 != '\0');
  bVar2 = true;
  DAT_18002f0e4 = DAT_18002f0e4 + -1;
LAB_180001eb8:
  if (DAT_18002f0e0 != 2) {
    FUN_180002108(0x1f,uVar4,param_3,param_4,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
    pcVar3 = (code *)SoftwareBreakpoint(1,0x180001f18);
    (*pcVar3)();
  }
  _execute_onexit_table(&DAT_18002f0f0);
  if (!bVar2) {
    DAT_18002f068 = 0xffffffff;
    DAT_18002f0e0 = 0;
    return 0;
  }
  do {
    cVar1 = '\x01';
    bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
    if (bVar2) {
      DAT_18002f0d8 = 0;
      cVar1 = ExclusiveMonitorsStatus();
    }
  } while (cVar1 != '\0');
  DAT_18002f068 = 0xffffffff;
  DAT_18002f0e0 = 0;
  return 0;
}

