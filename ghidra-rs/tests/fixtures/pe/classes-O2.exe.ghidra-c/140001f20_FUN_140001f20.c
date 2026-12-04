
/* WARNING: Removing unreachable block (ram,0x00014000229c) */
/* WARNING: Removing unreachable block (ram,0x0001400020cc) */
/* WARNING: Removing unreachable block (ram,0x0001400020d4) */

uint FUN_140001f20(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined *param_4)

{
  void *pvVar1;
  undefined4 uVar2;
  ulonglong uVar3;
  uint uVar4;
  int iVar5;
  ulonglong *puVar6;
  FILE *_File;
  undefined4 *puVar7;
  undefined8 uVar8;
  void *pvVar9;
  longlong lVar10;
  undefined8 *puVar11;
  code *pcVar12;
  undefined8 *puVar13;
  undefined8 *puVar14;
  undefined8 *_Size;
  undefined8 *puVar15;
  longlong lVar16;
  longlong lVar17;
  bool bVar18;
  undefined4 local_44;
  
  pvVar1 = StackBase;
  pvVar9 = (void *)0x0;
  LOCK();
  bVar18 = DAT_14006f4c0 == (void *)0x0;
  if (bVar18) {
    DAT_14006f4c0 = pvVar1;
  }
  else {
    pvVar9 = DAT_14006f4c0;
  }
  UNLOCK();
  if (StackBase != pvVar9 && !bVar18) {
    do {
      Sleep(1000);
      pvVar9 = (void *)0x0;
      LOCK();
      bVar18 = DAT_14006f4c0 == (void *)0x0;
      if (bVar18) {
        DAT_14006f4c0 = pvVar1;
      }
      else {
        pvVar9 = DAT_14006f4c0;
      }
      UNLOCK();
    } while ((!bVar18) && (pvVar1 != pvVar9));
  }
  if (DAT_14006f4c8 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_140002680(0x1f,param_2,param_3,param_4);
  }
  if (DAT_14006f4c8 != 0) {
    DAT_1400705c0 = '\x01';
joined_r0x00014000227f:
    if (bVar18) {
      LOCK();
      DAT_14006f4c0 = (void *)0x0;
      UNLOCK();
    }
    tls_callback_0(0,2);
    uVar3 = DAT_140070560;
    puVar6 = (ulonglong *)FUN_140002670();
    *puVar6 = uVar3;
    uVar4 = FUN_140001030(DAT_14006f4e4,DAT_14006f4e8,DAT_140070560,param_4);
    if (DAT_1400705d8 == 0) {
                    /* WARNING: Subroutine does not return */
      exit(uVar4);
    }
    if (DAT_1400705c0 == '\0') {
      _cexit();
    }
    return uVar4;
  }
  DAT_14006f4c8 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar13 = (undefined8 *)0x0;
  puVar15 = (undefined8 *)0x4;
  param_4 = (undefined *)0x0;
  setvbuf(_File,(char *)0x0,4,0);
  pcVar12 = FUN_140002300;
  iVar5 = _crt_atexit();
  if (iVar5 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_140002740(pcVar12,puVar13,puVar15,(ulonglong)param_4);
  _set_invalid_parameter_handler(FUN_140002310);
  FUN_1400026c0();
  DAT_14006f47c = 1;
  DAT_14006f480 = 1;
  DAT_14006f484 = 1;
  DAT_1400705d8 = 0;
  _set_app_type(2 - (uint)(DAT_14006f478 == 0));
  uVar2 = DAT_14006f4d4;
  puVar7 = (undefined4 *)__p__fmode();
  *puVar7 = uVar2;
  uVar2 = DAT_14006f4cc;
  puVar7 = (undefined4 *)__p__commode();
  *puVar7 = uVar2;
  uVar8 = FUN_140002c50();
  if (-1 < (int)uVar8) {
    if (DAT_14006f000 == 1) {
      FUN_140002650(FUN_1400026d0);
    }
    if (DAT_14006f010 == -1) {
      _configthreadlocale(-1);
    }
    puVar13 = &DAT_1400661a0;
    iVar5 = _initterm_e(&DAT_140066198);
    if (iVar5 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140002680(10,puVar13,puVar15,param_4);
    }
    local_44 = DAT_14006f4d8;
    param_4 = (undefined *)(ulonglong)DAT_14006f4d0;
    puVar13 = &DAT_14006f4e8;
    puVar15 = &DAT_140070560;
    uVar8 = FUN_140002400(&DAT_14006f4e4,&DAT_14006f4e8,&DAT_140070560,DAT_14006f4d0,&local_44);
    uVar4 = DAT_14006f4e4;
    if (-1 < (int)uVar8) {
      lVar16 = (longlong)(int)DAT_14006f4e4;
      pvVar9 = malloc(lVar16 * 8 + 8);
      pvVar1 = DAT_14006f4e8;
      if (pvVar9 != (void *)0x0) {
        if ((int)uVar4 < 1) {
          lVar16 = 0;
        }
        else {
          lVar17 = 0;
          do {
            puVar14 = *(undefined8 **)((longlong)pvVar1 + lVar17 * 8);
            lVar10 = FUN_14000f200((longlong)puVar14);
            _Size = (undefined8 *)(lVar10 + 1);
            puVar11 = malloc((size_t)_Size);
            *(undefined8 **)((longlong)pvVar9 + lVar17 * 8) = puVar11;
            if (puVar11 == (undefined8 *)0x0) goto LAB_1400022a1;
            FUN_140010230(puVar11,puVar14,(ulonglong)_Size);
            lVar17 = lVar17 + 1;
            puVar13 = puVar14;
            puVar15 = _Size;
          } while (lVar16 != lVar17);
        }
        *(undefined8 *)((longlong)pvVar9 + lVar16 * 8) = 0;
        DAT_14006f4e8 = pvVar9;
        SetUnhandledExceptionFilter(FUN_140002320);
        _initterm(&DAT_140066178,&DAT_140066180);
        FUN_140002530();
        DAT_14006f4c8 = 2;
        goto joined_r0x00014000227f;
      }
    }
  }
LAB_1400022a1:
                    /* WARNING: Subroutine does not return */
  FUN_140002680(8,puVar13,puVar15,param_4);
}

