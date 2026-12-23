
/* WARNING: Removing unreachable block (ram,0x0001400d12dc) */
/* WARNING: Removing unreachable block (ram,0x0001400d110c) */
/* WARNING: Removing unreachable block (ram,0x0001400d1114) */

ulonglong FUN_1400d0f60(undefined8 param_1,undefined8 param_2,undefined8 param_3,ulonglong param_4)

{
  void *pvVar1;
  undefined4 uVar2;
  uint uVar3;
  undefined *puVar4;
  int iVar5;
  undefined8 *puVar6;
  ulonglong uVar7;
  FILE *_File;
  undefined4 *puVar8;
  undefined8 uVar9;
  void *pvVar10;
  longlong lVar11;
  undefined8 *puVar12;
  code *pcVar13;
  undefined8 *puVar14;
  undefined8 *_Size;
  undefined8 *puVar15;
  longlong lVar16;
  longlong lVar17;
  bool bVar18;
  undefined4 local_44;
  
  pvVar1 = StackBase;
  pvVar10 = (void *)0x0;
  LOCK();
  bVar18 = DAT_14011ecd0 == (void *)0x0;
  if (bVar18) {
    DAT_14011ecd0 = pvVar1;
  }
  else {
    pvVar10 = DAT_14011ecd0;
  }
  UNLOCK();
  if (StackBase != pvVar10 && !bVar18) {
    do {
      Sleep(1000);
      pvVar10 = (void *)0x0;
      LOCK();
      bVar18 = DAT_14011ecd0 == (void *)0x0;
      if (bVar18) {
        DAT_14011ecd0 = pvVar1;
      }
      else {
        pvVar10 = DAT_14011ecd0;
      }
      UNLOCK();
    } while ((!bVar18) && (pvVar1 != pvVar10));
  }
  if (DAT_14011ecd8 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_1400d16c0(0x1f,param_2,param_3,param_4);
  }
  if (DAT_14011ecd8 != 0) {
    DAT_14011fd08 = '\x01';
joined_r0x0001400d12bf:
    if (bVar18) {
      LOCK();
      DAT_14011ecd0 = (void *)0x0;
      UNLOCK();
    }
    tls_callback_0(0,2);
    puVar4 = DAT_14011fd00;
    puVar6 = (undefined8 *)FUN_1400d16b0();
    *puVar6 = puVar4;
    uVar7 = FUN_140001000(DAT_14011ecf4,(longlong)DAT_14011ecf8,DAT_14011fd00,param_4);
    if (DAT_14011fd20 == 0) {
                    /* WARNING: Subroutine does not return */
      exit((int)uVar7);
    }
    if (DAT_14011fd08 == '\0') {
      uVar7 = uVar7 & 0xffffffff;
      _cexit();
    }
    return uVar7;
  }
  DAT_14011ecd8 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar6 = (undefined8 *)0x0;
  puVar15 = (undefined8 *)0x4;
  param_4 = 0;
  setvbuf(_File,(char *)0x0,4,0);
  pcVar13 = FUN_1400d1340;
  iVar5 = _crt_atexit();
  if (iVar5 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_1400d1780(pcVar13,puVar6,puVar15,param_4);
  _set_invalid_parameter_handler(FUN_1400d1350);
  FUN_1400d1700();
  DAT_14011ec8c = 1;
  DAT_14011ec90 = 1;
  DAT_14011ec94 = 1;
  DAT_14011fd20 = 0;
  _set_app_type(2 - (uint)(DAT_14011ec88 == 0));
  uVar2 = DAT_14011ece4;
  puVar8 = (undefined4 *)__p__fmode();
  *puVar8 = uVar2;
  uVar2 = DAT_14011ecdc;
  puVar8 = (undefined4 *)__p__commode();
  *puVar8 = uVar2;
  uVar9 = FUN_1400d1c90();
  if (-1 < (int)uVar9) {
    if (DAT_14011e748 == 1) {
      FUN_1400d1690(FUN_1400d1710);
    }
    if (DAT_14011e758 == -1) {
      _configthreadlocale(-1);
    }
    puVar6 = &DAT_140112240;
    iVar5 = _initterm_e(&DAT_140112238);
    if (iVar5 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400d16c0(10,puVar6,puVar15,param_4);
    }
    local_44 = DAT_14011ece8;
    param_4 = (ulonglong)DAT_14011ece0;
    puVar6 = &DAT_14011ecf8;
    puVar15 = &DAT_14011fd00;
    uVar9 = FUN_1400d1440(&DAT_14011ecf4,&DAT_14011ecf8,&DAT_14011fd00,DAT_14011ece0,&local_44);
    uVar3 = DAT_14011ecf4;
    if (-1 < (int)uVar9) {
      lVar16 = (longlong)(int)DAT_14011ecf4;
      pvVar10 = malloc(lVar16 * 8 + 8);
      pvVar1 = DAT_14011ecf8;
      if (pvVar10 != (void *)0x0) {
        if ((int)uVar3 < 1) {
          lVar16 = 0;
        }
        else {
          lVar17 = 0;
          do {
            puVar14 = *(undefined8 **)((longlong)pvVar1 + lVar17 * 8);
            lVar11 = FUN_1400d1d60((longlong)puVar14);
            _Size = (undefined8 *)(lVar11 + 1);
            puVar12 = malloc((size_t)_Size);
            *(undefined8 **)((longlong)pvVar10 + lVar17 * 8) = puVar12;
            if (puVar12 == (undefined8 *)0x0) goto LAB_1400d12e1;
            FUN_1400d2d90(puVar12,puVar14,(ulonglong)_Size);
            lVar17 = lVar17 + 1;
            puVar6 = puVar14;
            puVar15 = _Size;
          } while (lVar16 != lVar17);
        }
        *(undefined8 *)((longlong)pvVar10 + lVar16 * 8) = 0;
        DAT_14011ecf8 = pvVar10;
        SetUnhandledExceptionFilter(FUN_1400d1360);
        _initterm(&DAT_140112218,&DAT_140112220);
        FUN_1400d1570();
        DAT_14011ecd8 = 2;
        goto joined_r0x0001400d12bf;
      }
    }
  }
LAB_1400d12e1:
                    /* WARNING: Subroutine does not return */
  FUN_1400d16c0(8,puVar6,puVar15,param_4);
}

