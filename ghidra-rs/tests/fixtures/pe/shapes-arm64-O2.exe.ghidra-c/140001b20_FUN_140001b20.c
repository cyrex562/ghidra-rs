
/* WARNING: Removing unreachable block (ram,0x000140001bac) */
/* WARNING: Removing unreachable block (ram,0x000140001d2c) */
/* WARNING: Removing unreachable block (ram,0x000140001d24) */
/* WARNING: Removing unreachable block (ram,0x000140001d4c) */
/* WARNING: Removing unreachable block (ram,0x000140001d38) */

uint FUN_140001b20(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4,
                  undefined4 *param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  char cVar1;
  bool bVar2;
  code *pcVar3;
  uint uVar4;
  int iVar5;
  undefined8 *puVar6;
  FILE *_File;
  undefined4 *puVar7;
  undefined8 uVar8;
  undefined8 *puVar9;
  longlong lVar10;
  undefined8 *puVar11;
  undefined8 extraout_x1;
  undefined8 extraout_x1_00;
  undefined8 extraout_x1_01;
  undefined8 extraout_x1_02;
  undefined8 extraout_x1_03;
  undefined8 extraout_x1_04;
  undefined8 uVar12;
  ulonglong uVar13;
  undefined4 uVar14;
  longlong in_x18;
  longlong lVar15;
  undefined8 *puVar16;
  undefined8 *puVar17;
  longlong lVar18;
  undefined8 *puVar19;
  undefined1 auVar20 [16];
  undefined4 local_64;
  
  lVar15 = *(longlong *)(in_x18 + 8);
LAB_140001b4c:
  if (DAT_14002f0f8 == 0) goto code_r0x000140001b54;
  ClearExclusiveLocal();
  while (bVar2 = false, lVar15 != DAT_14002f0f8) {
    Sleep(1000);
    while (param_2 = extraout_x1, DAT_14002f0f8 == 0) {
      cVar1 = '\x01';
      bVar2 = (bool)ExclusiveMonitorPass(&DAT_14002f0f8,0x10);
      if (bVar2) {
        cVar1 = ExclusiveMonitorsStatus();
        DAT_14002f0f8 = lVar15;
      }
      if (cVar1 == '\0') {
        bVar2 = true;
        goto LAB_140001bbc;
      }
    }
    ClearExclusiveLocal();
  }
  goto LAB_140001bbc;
code_r0x000140001b54:
  cVar1 = '\x01';
  bVar2 = (bool)ExclusiveMonitorPass(&DAT_14002f0f8,0x10);
  if (bVar2) {
    cVar1 = ExclusiveMonitorsStatus();
    DAT_14002f0f8 = lVar15;
  }
  if (cVar1 == '\0') goto code_r0x000140001b5c;
  goto LAB_140001b4c;
code_r0x000140001b5c:
  bVar2 = true;
LAB_140001bbc:
  if (DAT_14002f100 == 1) {
    FUN_1400022a8(0x1f,param_2,param_3,param_4,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
    pcVar3 = (code *)SoftwareBreakpoint(1,0x140001f20);
    (*pcVar3)();
  }
  if (DAT_14002f100 != 0) {
    DAT_140030148 = 1;
joined_r0x000140001eec:
    if (bVar2) {
      do {
        cVar1 = '\x01';
        bVar2 = (bool)ExclusiveMonitorPass(&DAT_14002f0f8,0x10);
        if (bVar2) {
          DAT_14002f0f8 = 0;
          cVar1 = ExclusiveMonitorsStatus();
        }
      } while (cVar1 != '\0');
    }
    tls_callback_0(0,2);
    uVar12 = DAT_140030140;
    puVar6 = (undefined8 *)FUN_140002298();
    uVar4 = DAT_14002f11c;
    *puVar6 = uVar12;
    uVar4 = FUN_140001744(uVar4,(longlong)DAT_14002f120);
    if (DAT_140030160 == 0) {
                    /* WARNING: Subroutine does not return */
      exit(uVar4);
    }
    if ((DAT_140030148 & 1) == 0) {
      _cexit();
    }
    return uVar4;
  }
  DAT_14002f100 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar6 = (undefined8 *)0x4;
  uVar13 = 0;
  setvbuf(_File,(char *)0x0,4,0);
  auVar20 = _crt_atexit(&LAB_140001f50);
  if (auVar20._0_4_ != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_140002348(auVar20._0_8_,auVar20._8_8_,(ulonglong)puVar6,uVar13,(longlong)param_5,param_6,
                param_7,param_8);
  _set_invalid_parameter_handler((_invalid_parameter_handler)&DAT_140001f58);
  _fpreset();
  DAT_14002f0b8 = 1;
  DAT_14002f0bc = 1;
  DAT_14002f0c0 = 1;
  DAT_140030160 = 0;
  uVar14 = 1;
  if (DAT_14002f0b4 != 0) {
    uVar14 = 2;
  }
  _set_app_type(uVar14);
  uVar14 = DAT_14002f10c;
  puVar7 = (undefined4 *)__p__fmode();
  *puVar7 = uVar14;
  uVar14 = DAT_14002f104;
  puVar7 = (undefined4 *)__p__commode();
  *puVar7 = uVar14;
  uVar8 = FUN_14000282c();
  uVar12 = extraout_x1_00;
  if (-1 < (int)uVar8) {
    if (DAT_14002f05c == 1) {
      FUN_14000228c(FUN_1400022dc);
    }
    if (DAT_14002f068 == -1) {
      _configthreadlocale(-1);
    }
    iVar5 = _initterm_e(&DAT_14002c390,&DAT_14002c398);
    if (iVar5 != 0) {
      FUN_1400022a8(10,extraout_x1_01,puVar6,uVar13,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
      pcVar3 = (code *)SoftwareBreakpoint(1,0x140001f3c);
      (*pcVar3)();
    }
    puVar6 = &DAT_140030140;
    local_64 = DAT_14002f110;
    uVar13 = (ulonglong)DAT_14002f108;
    param_5 = &local_64;
    uVar8 = FUN_140002040(&DAT_14002f11c,&DAT_14002f120,&DAT_140030140,DAT_14002f108,param_5);
    uVar4 = DAT_14002f11c;
    uVar12 = extraout_x1_02;
    if (-1 < (int)uVar8) {
      lVar15 = (longlong)(int)DAT_14002f11c;
      puVar9 = malloc(lVar15 * 8 + 8);
      uVar12 = extraout_x1_03;
      if (puVar9 != (undefined8 *)0x0) {
        if ((int)uVar4 < 1) {
          lVar15 = 0;
        }
        else {
          puVar16 = puVar9;
          lVar18 = lVar15;
          puVar19 = DAT_14002f120;
          do {
            puVar17 = (undefined8 *)*puVar19;
            lVar10 = FUN_1400028ac((longlong)puVar17);
            puVar11 = malloc(lVar10 + 1);
            *puVar16 = puVar11;
            uVar12 = extraout_x1_04;
            if (puVar11 == (undefined8 *)0x0) goto LAB_140001f08;
            puVar6 = (undefined8 *)(lVar10 + 1);
            FUN_1400035fc(puVar11,puVar17,(ulonglong)puVar6);
            lVar18 = lVar18 + -1;
            puVar16 = puVar16 + 1;
            puVar19 = puVar19 + 1;
          } while (lVar18 != 0);
        }
        puVar9[lVar15] = 0;
        DAT_14002f120 = puVar9;
        SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)&LAB_140001f5c);
        _initterm(&DAT_14002c370,&DAT_14002c378);
        FUN_140002164();
        DAT_14002f100 = 2;
        goto joined_r0x000140001eec;
      }
    }
  }
LAB_140001f08:
  FUN_1400022a8(8,uVar12,puVar6,uVar13,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
  pcVar3 = (code *)SoftwareBreakpoint(1,0x140001f14);
  (*pcVar3)();
}

