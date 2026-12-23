
/* WARNING: Removing unreachable block (ram,0x000140001234) */
/* WARNING: Removing unreachable block (ram,0x0001400013b4) */
/* WARNING: Removing unreachable block (ram,0x0001400013ac) */
/* WARNING: Removing unreachable block (ram,0x0001400013d4) */
/* WARNING: Removing unreachable block (ram,0x0001400013c0) */

ulonglong FUN_1400011a8(undefined8 param_1,undefined8 param_2,undefined8 param_3,ulonglong param_4,
                       undefined4 *param_5,undefined8 param_6,undefined8 param_7,undefined8 param_8)

{
  char cVar1;
  bool bVar2;
  uint uVar3;
  code *pcVar4;
  int iVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  FILE *_File;
  undefined4 *puVar8;
  undefined8 uVar9;
  undefined8 *puVar10;
  longlong lVar11;
  undefined8 *puVar12;
  undefined8 extraout_x1;
  undefined8 extraout_x1_00;
  undefined8 extraout_x1_01;
  undefined8 extraout_x1_02;
  undefined8 extraout_x1_03;
  undefined8 extraout_x1_04;
  undefined8 uVar13;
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
LAB_1400011d4:
  if (DAT_14002f0a0 == 0) goto code_r0x0001400011dc;
  ClearExclusiveLocal();
  while (bVar2 = false, lVar15 != DAT_14002f0a0) {
    Sleep(1000);
    while (param_2 = extraout_x1, DAT_14002f0a0 == 0) {
      cVar1 = '\x01';
      bVar2 = (bool)ExclusiveMonitorPass(&DAT_14002f0a0,0x10);
      if (bVar2) {
        cVar1 = ExclusiveMonitorsStatus();
        DAT_14002f0a0 = lVar15;
      }
      if (cVar1 == '\0') {
        bVar2 = true;
        goto LAB_140001244;
      }
    }
    ClearExclusiveLocal();
  }
  goto LAB_140001244;
code_r0x0001400011dc:
  cVar1 = '\x01';
  bVar2 = (bool)ExclusiveMonitorPass(&DAT_14002f0a0,0x10);
  if (bVar2) {
    cVar1 = ExclusiveMonitorsStatus();
    DAT_14002f0a0 = lVar15;
  }
  if (cVar1 == '\0') goto code_r0x0001400011e4;
  goto LAB_1400011d4;
code_r0x0001400011e4:
  bVar2 = true;
LAB_140001244:
  if (DAT_14002f0a8 == 1) {
    FUN_140001930(0x1f,param_2,param_3,param_4,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
    pcVar4 = (code *)SoftwareBreakpoint(1,0x1400015a8);
    (*pcVar4)();
  }
  if (DAT_14002f0a8 != 0) {
    DAT_140030108 = 1;
joined_r0x000140001574:
    if (bVar2) {
      do {
        cVar1 = '\x01';
        bVar2 = (bool)ExclusiveMonitorPass(&DAT_14002f0a0,0x10);
        if (bVar2) {
          DAT_14002f0a0 = 0;
          cVar1 = ExclusiveMonitorsStatus();
        }
      } while (cVar1 != '\0');
    }
    tls_callback_0(0,2);
    uVar13 = DAT_140030100;
    puVar6 = (undefined8 *)FUN_140001920();
    uVar3 = DAT_14002f0c4;
    *puVar6 = uVar13;
    uVar7 = FUN_1400010fc(uVar3,DAT_14002f0c8,DAT_140030100,param_4,param_5,param_6,param_7,param_8)
    ;
    if (DAT_140030120 == 0) {
                    /* WARNING: Subroutine does not return */
      exit((int)uVar7);
    }
    if ((DAT_140030108 & 1) == 0) {
      uVar7 = uVar7 & 0xffffffff;
      _cexit();
    }
    return uVar7;
  }
  DAT_14002f0a8 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar6 = (undefined8 *)0x4;
  param_4 = 0;
  setvbuf(_File,(char *)0x0,4,0);
  auVar20 = _crt_atexit(&LAB_1400015d8);
  if (auVar20._0_4_ != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_1400019d0(auVar20._0_8_,auVar20._8_8_,(ulonglong)puVar6,param_4,(longlong)param_5,param_6,
                param_7,param_8);
  _set_invalid_parameter_handler((_invalid_parameter_handler)&DAT_1400015e0);
  _fpreset();
  DAT_14002f060 = 1;
  DAT_14002f064 = 1;
  DAT_14002f068 = 1;
  DAT_140030120 = 0;
  uVar14 = 1;
  if (DAT_14002f05c != 0) {
    uVar14 = 2;
  }
  _set_app_type(uVar14);
  uVar14 = DAT_14002f0b4;
  puVar8 = (undefined4 *)__p__fmode();
  *puVar8 = uVar14;
  uVar14 = DAT_14002f0ac;
  puVar8 = (undefined4 *)__p__commode();
  *puVar8 = uVar14;
  uVar9 = FUN_140001eb4();
  uVar13 = extraout_x1_00;
  if (-1 < (int)uVar9) {
    if (DAT_14002f000 == 1) {
      FUN_140001914(FUN_140001964);
    }
    if (DAT_14002f010 == -1) {
      _configthreadlocale(-1);
    }
    iVar5 = _initterm_e(&DAT_14002c310,&DAT_14002c318);
    if (iVar5 != 0) {
      FUN_140001930(10,extraout_x1_01,puVar6,param_4,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
      pcVar4 = (code *)SoftwareBreakpoint(1,0x1400015c4);
      (*pcVar4)();
    }
    puVar6 = &DAT_140030100;
    local_64 = DAT_14002f0b8;
    param_4 = (ulonglong)DAT_14002f0b0;
    param_5 = &local_64;
    uVar9 = FUN_1400016c8(&DAT_14002f0c4,&DAT_14002f0c8,&DAT_140030100,DAT_14002f0b0,param_5);
    uVar3 = DAT_14002f0c4;
    uVar13 = extraout_x1_02;
    if (-1 < (int)uVar9) {
      lVar15 = (longlong)(int)DAT_14002f0c4;
      puVar10 = malloc(lVar15 * 8 + 8);
      uVar13 = extraout_x1_03;
      if (puVar10 != (undefined8 *)0x0) {
        if ((int)uVar3 < 1) {
          lVar15 = 0;
        }
        else {
          puVar16 = puVar10;
          lVar18 = lVar15;
          puVar19 = DAT_14002f0c8;
          do {
            puVar17 = (undefined8 *)*puVar19;
            lVar11 = FUN_140001f34((longlong)puVar17);
            puVar12 = malloc(lVar11 + 1);
            *puVar16 = puVar12;
            uVar13 = extraout_x1_04;
            if (puVar12 == (undefined8 *)0x0) goto LAB_140001590;
            puVar6 = (undefined8 *)(lVar11 + 1);
            FUN_140002c84(puVar12,puVar17,(ulonglong)puVar6);
            lVar18 = lVar18 + -1;
            puVar16 = puVar16 + 1;
            puVar19 = puVar19 + 1;
          } while (lVar18 != 0);
        }
        puVar10[lVar15] = 0;
        DAT_14002f0c8 = puVar10;
        SetUnhandledExceptionFilter((LPTOP_LEVEL_EXCEPTION_FILTER)&LAB_1400015e4);
        _initterm(&DAT_14002c2f0,&DAT_14002c2f8);
        FUN_1400017ec();
        DAT_14002f0a8 = 2;
        goto joined_r0x000140001574;
      }
    }
  }
LAB_140001590:
  FUN_140001930(8,uVar13,puVar6,param_4,param_5,param_6,param_7,param_8);
                    /* WARNING: Does not return */
  pcVar4 = (code *)SoftwareBreakpoint(1,0x14000159c);
  (*pcVar4)();
}

