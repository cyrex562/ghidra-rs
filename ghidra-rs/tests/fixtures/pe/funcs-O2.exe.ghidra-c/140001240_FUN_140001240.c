
/* WARNING: Removing unreachable block (ram,0x0001400015bc) */
/* WARNING: Removing unreachable block (ram,0x0001400013ec) */
/* WARNING: Removing unreachable block (ram,0x0001400013f4) */

ulonglong FUN_140001240(undefined8 param_1,undefined8 param_2,undefined8 param_3,ulonglong param_4)

{
  void *pvVar1;
  undefined4 uVar2;
  uint uVar3;
  int iVar4;
  undefined8 *puVar5;
  ulonglong uVar6;
  FILE *_File;
  undefined4 *puVar7;
  undefined8 uVar8;
  void *pvVar9;
  longlong lVar10;
  undefined8 *puVar11;
  code *pcVar12;
  undefined8 *puVar13;
  undefined8 *_Size;
  undefined8 *puVar14;
  longlong lVar15;
  longlong lVar16;
  bool bVar17;
  undefined4 local_44;
  
  pvVar1 = StackBase;
  pvVar9 = (void *)0x0;
  LOCK();
  bVar17 = DAT_1400370a0 == (void *)0x0;
  if (bVar17) {
    DAT_1400370a0 = pvVar1;
  }
  else {
    pvVar9 = DAT_1400370a0;
  }
  UNLOCK();
  if (StackBase != pvVar9 && !bVar17) {
    do {
      Sleep(1000);
      pvVar9 = (void *)0x0;
      LOCK();
      bVar17 = DAT_1400370a0 == (void *)0x0;
      if (bVar17) {
        DAT_1400370a0 = pvVar1;
      }
      else {
        pvVar9 = DAT_1400370a0;
      }
      UNLOCK();
    } while ((!bVar17) && (pvVar1 != pvVar9));
  }
  if (DAT_1400370a8 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_1400019a0(0x1f,param_2,param_3,param_4);
  }
  if (DAT_1400370a8 != 0) {
    DAT_140038108 = '\x01';
joined_r0x00014000159f:
    if (bVar17) {
      LOCK();
      DAT_1400370a0 = (void *)0x0;
      UNLOCK();
    }
    tls_callback_0(0,2);
    uVar8 = DAT_140038100;
    puVar5 = (undefined8 *)FUN_140001990();
    *puVar5 = uVar8;
    uVar6 = FUN_140001190(DAT_1400370c4,DAT_1400370c8,DAT_140038100,param_4);
    if (DAT_140038120 == 0) {
                    /* WARNING: Subroutine does not return */
      exit((int)uVar6);
    }
    if (DAT_140038108 == '\0') {
      uVar6 = uVar6 & 0xffffffff;
      _cexit();
    }
    return uVar6;
  }
  DAT_1400370a8 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar5 = (undefined8 *)0x0;
  puVar14 = (undefined8 *)0x4;
  param_4 = 0;
  setvbuf(_File,(char *)0x0,4,0);
  pcVar12 = FUN_140001620;
  iVar4 = _crt_atexit();
  if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_140001a60(pcVar12,puVar5,puVar14,param_4);
  _set_invalid_parameter_handler(FUN_140001630);
  FUN_1400019e0();
  DAT_140037060 = 1;
  DAT_140037064 = 1;
  DAT_140037068 = 1;
  DAT_140038120 = 0;
  _set_app_type(2 - (uint)(DAT_14003705c == 0));
  uVar2 = DAT_1400370b4;
  puVar7 = (undefined4 *)__p__fmode();
  *puVar7 = uVar2;
  uVar2 = DAT_1400370ac;
  puVar7 = (undefined4 *)__p__commode();
  *puVar7 = uVar2;
  uVar8 = FUN_140001f70();
  if (-1 < (int)uVar8) {
    if (DAT_140037000 == 1) {
      FUN_140001970(FUN_1400019f0);
    }
    if (DAT_140037010 == -1) {
      _configthreadlocale(-1);
    }
    puVar5 = &DAT_1400334e0;
    iVar4 = _initterm_e(&DAT_1400334d8);
    if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400019a0(10,puVar5,puVar14,param_4);
    }
    local_44 = DAT_1400370b8;
    param_4 = (ulonglong)DAT_1400370b0;
    puVar5 = &DAT_1400370c8;
    puVar14 = &DAT_140038100;
    uVar8 = FUN_140001720(&DAT_1400370c4,&DAT_1400370c8,&DAT_140038100,DAT_1400370b0,&local_44);
    uVar3 = DAT_1400370c4;
    if (-1 < (int)uVar8) {
      lVar15 = (longlong)(int)DAT_1400370c4;
      pvVar9 = malloc(lVar15 * 8 + 8);
      pvVar1 = DAT_1400370c8;
      if (pvVar9 != (void *)0x0) {
        if ((int)uVar3 < 1) {
          lVar15 = 0;
        }
        else {
          lVar16 = 0;
          do {
            puVar13 = *(undefined8 **)((longlong)pvVar1 + lVar16 * 8);
            lVar10 = FUN_140001ff0((longlong)puVar13);
            _Size = (undefined8 *)(lVar10 + 1);
            puVar11 = malloc((size_t)_Size);
            *(undefined8 **)((longlong)pvVar9 + lVar16 * 8) = puVar11;
            if (puVar11 == (undefined8 *)0x0) goto LAB_1400015c1;
            FUN_140003020(puVar11,puVar13,(ulonglong)_Size);
            lVar16 = lVar16 + 1;
            puVar5 = puVar13;
            puVar14 = _Size;
          } while (lVar15 != lVar16);
        }
        *(undefined8 *)((longlong)pvVar9 + lVar15 * 8) = 0;
        DAT_1400370c8 = pvVar9;
        SetUnhandledExceptionFilter(FUN_140001640);
        _initterm(&DAT_1400334b8,&DAT_1400334c0);
        FUN_140001850();
        DAT_1400370a8 = 2;
        goto joined_r0x00014000159f;
      }
    }
  }
LAB_1400015c1:
                    /* WARNING: Subroutine does not return */
  FUN_1400019a0(8,puVar5,puVar14,param_4);
}

