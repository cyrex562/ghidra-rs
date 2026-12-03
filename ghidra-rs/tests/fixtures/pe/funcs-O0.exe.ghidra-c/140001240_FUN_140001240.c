
/* WARNING: Removing unreachable block (ram,0x0001400015bc) */
/* WARNING: Removing unreachable block (ram,0x0001400013ec) */
/* WARNING: Removing unreachable block (ram,0x0001400013f4) */

ulonglong FUN_140001240(undefined8 param_1,undefined8 param_2,undefined8 param_3,ulonglong param_4)

{
  void *pvVar1;
  undefined4 uVar2;
  int iVar3;
  undefined8 *puVar4;
  ulonglong uVar5;
  FILE *_File;
  undefined4 *puVar6;
  undefined8 uVar7;
  void *pvVar8;
  longlong lVar9;
  undefined8 *puVar10;
  code *pcVar11;
  undefined8 *puVar12;
  undefined8 *_Size;
  undefined8 *puVar13;
  longlong lVar14;
  longlong lVar15;
  bool bVar16;
  undefined4 local_44;
  
  pvVar1 = StackBase;
  pvVar8 = (void *)0x0;
  LOCK();
  bVar16 = DAT_1400370a0 == (void *)0x0;
  if (bVar16) {
    DAT_1400370a0 = pvVar1;
  }
  else {
    pvVar8 = DAT_1400370a0;
  }
  UNLOCK();
  if (StackBase != pvVar8 && !bVar16) {
    do {
      Sleep(1000);
      pvVar8 = (void *)0x0;
      LOCK();
      bVar16 = DAT_1400370a0 == (void *)0x0;
      if (bVar16) {
        DAT_1400370a0 = pvVar1;
      }
      else {
        pvVar8 = DAT_1400370a0;
      }
      UNLOCK();
    } while ((!bVar16) && (pvVar1 != pvVar8));
  }
  if (DAT_1400370a8 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_1400019a0(0x1f,param_2,param_3,param_4);
  }
  if (DAT_1400370a8 != 0) {
    DAT_140038108 = '\x01';
joined_r0x00014000159f:
    if (bVar16) {
      LOCK();
      DAT_1400370a0 = (void *)0x0;
      UNLOCK();
    }
    tls_callback_0(0,2);
    uVar7 = DAT_140038100;
    puVar4 = (undefined8 *)FUN_140001990();
    *puVar4 = uVar7;
    uVar5 = FUN_140001150(DAT_1400370c4,DAT_1400370c8,DAT_140038100,param_4);
    if (DAT_140038120 == 0) {
                    /* WARNING: Subroutine does not return */
      exit((int)uVar5);
    }
    if (DAT_140038108 == '\0') {
      uVar5 = uVar5 & 0xffffffff;
      _cexit();
    }
    return uVar5;
  }
  DAT_1400370a8 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar4 = (undefined8 *)0x0;
  puVar13 = (undefined8 *)0x4;
  param_4 = 0;
  setvbuf(_File,(char *)0x0,4,0);
  pcVar11 = FUN_140001620;
  iVar3 = _crt_atexit();
  if (iVar3 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_140001a60(pcVar11,puVar4,puVar13,param_4);
  _set_invalid_parameter_handler(FUN_140001630);
  FUN_1400019e0();
  DAT_140037060 = 1;
  DAT_140037064 = 1;
  DAT_140037068 = 1;
  DAT_140038120 = 0;
  _set_app_type(2 - (uint)(DAT_14003705c == 0));
  uVar2 = DAT_1400370b4;
  puVar6 = (undefined4 *)__p__fmode();
  *puVar6 = uVar2;
  uVar2 = DAT_1400370ac;
  puVar6 = (undefined4 *)__p__commode();
  *puVar6 = uVar2;
  uVar7 = FUN_140001f70();
  if (-1 < (int)uVar7) {
    if (DAT_140037000 == 1) {
      FUN_140001970(FUN_1400019f0);
    }
    if (DAT_140037010 == -1) {
      _configthreadlocale(-1);
    }
    puVar4 = &DAT_1400334c0;
    iVar3 = _initterm_e(&DAT_1400334b8);
    if (iVar3 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400019a0(10,puVar4,puVar13,param_4);
    }
    local_44 = DAT_1400370b8;
    param_4 = (ulonglong)DAT_1400370b0;
    puVar4 = &DAT_1400370c8;
    puVar13 = &DAT_140038100;
    uVar7 = FUN_140001720(&DAT_1400370c4,&DAT_1400370c8,&DAT_140038100,DAT_1400370b0,&local_44);
    iVar3 = DAT_1400370c4;
    if (-1 < (int)uVar7) {
      lVar14 = (longlong)DAT_1400370c4;
      pvVar8 = malloc(lVar14 * 8 + 8);
      pvVar1 = DAT_1400370c8;
      if (pvVar8 != (void *)0x0) {
        if (iVar3 < 1) {
          lVar14 = 0;
        }
        else {
          lVar15 = 0;
          do {
            puVar12 = *(undefined8 **)((longlong)pvVar1 + lVar15 * 8);
            lVar9 = FUN_140001ff0((longlong)puVar12);
            _Size = (undefined8 *)(lVar9 + 1);
            puVar10 = malloc((size_t)_Size);
            *(undefined8 **)((longlong)pvVar8 + lVar15 * 8) = puVar10;
            if (puVar10 == (undefined8 *)0x0) goto LAB_1400015c1;
            FUN_140003020(puVar10,puVar12,(ulonglong)_Size);
            lVar15 = lVar15 + 1;
            puVar4 = puVar12;
            puVar13 = _Size;
          } while (lVar14 != lVar15);
        }
        *(undefined8 *)((longlong)pvVar8 + lVar14 * 8) = 0;
        DAT_1400370c8 = pvVar8;
        SetUnhandledExceptionFilter(FUN_140001640);
        _initterm(&DAT_140033498,&DAT_1400334a0);
        FUN_140001850();
        DAT_1400370a8 = 2;
        goto joined_r0x00014000159f;
      }
    }
  }
LAB_1400015c1:
                    /* WARNING: Subroutine does not return */
  FUN_1400019a0(8,puVar4,puVar13,param_4);
}

