
/* WARNING: Removing unreachable block (ram,0x000180001bb0) */
/* WARNING: Removing unreachable block (ram,0x000180001c28) */

undefined8
_CRT_INIT(undefined8 param_1,undefined8 param_2,ulonglong param_3,longlong param_4,longlong param_5,
         undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  char cVar1;
  bool bVar2;
  bool bVar3;
  code *pcVar4;
  int iVar5;
  undefined8 extraout_x0;
  undefined8 uVar6;
  ulonglong uVar7;
  undefined8 extraout_x1;
  undefined8 extraout_x1_00;
  longlong in_x18;
  longlong lVar8;
  
                    /* 0x1b0c  1  _CRT_INIT */
  if ((int)param_2 == 1) {
    lVar8 = *(longlong *)(in_x18 + 8);
LAB_180001bc8:
    uVar6 = param_1;
    if (DAT_18002f0d8 == 0) goto code_r0x000180001bd0;
    ClearExclusiveLocal();
    while (bVar2 = false, lVar8 != DAT_18002f0d8) {
      Sleep(1000);
      while (uVar6 = extraout_x0, param_2 = extraout_x1_00, DAT_18002f0d8 == 0) {
        cVar1 = '\x01';
        bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
        if (bVar2) {
          cVar1 = ExclusiveMonitorsStatus();
          DAT_18002f0d8 = lVar8;
        }
        if (cVar1 == '\0') {
          bVar2 = true;
          goto LAB_180001c38;
        }
      }
      ClearExclusiveLocal();
    }
    goto LAB_180001c38;
  }
  if ((int)param_2 != 0) {
    return 1;
  }
  if (DAT_18002f0e4 < 1) {
    return 0;
  }
  lVar8 = *(longlong *)(in_x18 + 8);
  DAT_18002f0e4 = DAT_18002f0e4 + -1;
LAB_180001b50:
  if (DAT_18002f0d8 == 0) goto code_r0x000180001b58;
  ClearExclusiveLocal();
  while (bVar2 = false, lVar8 != DAT_18002f0d8) {
    Sleep(1000);
    while (param_2 = extraout_x1, DAT_18002f0d8 == 0) {
      cVar1 = '\x01';
      bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
      if (bVar2) {
        cVar1 = ExclusiveMonitorsStatus();
        DAT_18002f0d8 = lVar8;
      }
      if (cVar1 == '\0') {
        bVar2 = true;
        goto LAB_180001d08;
      }
    }
    ClearExclusiveLocal();
  }
  goto LAB_180001d08;
code_r0x000180001bd0:
  cVar1 = '\x01';
  bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
  if (bVar2) {
    cVar1 = ExclusiveMonitorsStatus();
    DAT_18002f0d8 = lVar8;
  }
  if (cVar1 == '\0') goto code_r0x000180001bd8;
  goto LAB_180001bc8;
code_r0x000180001bd8:
  bVar2 = true;
LAB_180001c38:
  if (DAT_18002f0e0 == 0) {
    DAT_18002f0e0 = 1;
    FUN_18000213c(uVar6,param_2,param_3,param_4,param_5,param_6,param_7,param_8);
    iVar5 = _initialize_onexit_table(&DAT_18002f0f0);
    if ((iVar5 == 0) && (iVar5 = _initterm_e(&DAT_18002c220,&DAT_18002c228), iVar5 == 0)) {
      uVar7 = _initterm(&DAT_18002c200,&DAT_18002c208);
      FUN_180002080(uVar7);
      DAT_18002f0e0 = 2;
      bVar3 = true;
    }
    else {
      bVar3 = false;
    }
    if (bVar2) {
      do {
        cVar1 = '\x01';
        bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
        if (bVar2) {
          DAT_18002f0d8 = 0;
          cVar1 = ExclusiveMonitorsStatus();
        }
      } while (cVar1 != '\0');
    }
    if (bVar3) {
      tls_callback_0(param_1,2);
      DAT_18002f0e4 = DAT_18002f0e4 + 1;
      return 1;
    }
    return 0;
  }
  goto LAB_180001d54;
code_r0x000180001b58:
  cVar1 = '\x01';
  bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
  if (bVar2) {
    cVar1 = ExclusiveMonitorsStatus();
    DAT_18002f0d8 = lVar8;
  }
  if (cVar1 == '\0') goto code_r0x000180001b60;
  goto LAB_180001b50;
code_r0x000180001b60:
  bVar2 = true;
LAB_180001d08:
  if (DAT_18002f0e0 == 2) {
    _execute_onexit_table(&DAT_18002f0f0);
    if (bVar2) {
      do {
        cVar1 = '\x01';
        bVar2 = (bool)ExclusiveMonitorPass(&DAT_18002f0d8,0x10);
        if (bVar2) {
          DAT_18002f0d8 = 0;
          cVar1 = ExclusiveMonitorsStatus();
        }
      } while (cVar1 != '\0');
    }
    DAT_18002f0e0 = 0;
    return 1;
  }
LAB_180001d54:
  FUN_180002108(0x1f,param_2,param_3,param_4,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
  pcVar4 = (code *)SoftwareBreakpoint(1,0x180001d60);
  (*pcVar4)();
}

