
/* WARNING: Removing unreachable block (ram,0x000140004cac) */
/* WARNING: Removing unreachable block (ram,0x000140004adc) */
/* WARNING: Removing unreachable block (ram,0x000140004ae4) */

uint FUN_140004930(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined *param_4)

{
  void *pvVar1;
  undefined4 uVar2;
  uint uVar3;
  int iVar4;
  undefined8 *puVar5;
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
  bVar16 = DAT_1400724c0 == (void *)0x0;
  if (bVar16) {
    DAT_1400724c0 = pvVar1;
  }
  else {
    pvVar8 = DAT_1400724c0;
  }
  UNLOCK();
  if (StackBase != pvVar8 && !bVar16) {
    do {
      Sleep(1000);
      pvVar8 = (void *)0x0;
      LOCK();
      bVar16 = DAT_1400724c0 == (void *)0x0;
      if (bVar16) {
        DAT_1400724c0 = pvVar1;
      }
      else {
        pvVar8 = DAT_1400724c0;
      }
      UNLOCK();
    } while ((!bVar16) && (pvVar1 != pvVar8));
  }
  if (DAT_1400724c8 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_140005090(0x1f,param_2,param_3,param_4);
  }
  if (DAT_1400724c8 != 0) {
    DAT_1400735c0 = '\x01';
joined_r0x000140004c8f:
    if (bVar16) {
      LOCK();
      DAT_1400724c0 = (void *)0x0;
      UNLOCK();
    }
    tls_callback_0(0,2);
    uVar7 = DAT_140073560;
    puVar5 = (undefined8 *)FUN_140005080();
    *puVar5 = uVar7;
    uVar3 = FUN_140001060(DAT_1400724e4,DAT_1400724e8,DAT_140073560,param_4);
    if (DAT_1400735d8 == 0) {
                    /* WARNING: Subroutine does not return */
      exit(uVar3);
    }
    if (DAT_1400735c0 == '\0') {
      _cexit();
    }
    return uVar3;
  }
  DAT_1400724c8 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar5 = (undefined8 *)0x0;
  puVar13 = (undefined8 *)0x4;
  param_4 = (undefined *)0x0;
  setvbuf(_File,(char *)0x0,4,0);
  pcVar11 = FUN_140004d10;
  iVar4 = _crt_atexit();
  if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_140005150(pcVar11,puVar5,puVar13,(ulonglong)param_4);
  _set_invalid_parameter_handler(FUN_140004d20);
  FUN_1400050d0();
  DAT_14007247c = 1;
  DAT_140072480 = 1;
  DAT_140072484 = 1;
  DAT_1400735d8 = 0;
  _set_app_type(2 - (uint)(DAT_140072478 == 0));
  uVar2 = DAT_1400724d4;
  puVar6 = (undefined4 *)__p__fmode();
  *puVar6 = uVar2;
  uVar2 = DAT_1400724cc;
  puVar6 = (undefined4 *)__p__commode();
  *puVar6 = uVar2;
  uVar7 = FUN_140005660();
  if (-1 < (int)uVar7) {
    if (DAT_140072000 == 1) {
      FUN_140005060(FUN_1400050e0);
    }
    if (DAT_140072010 == -1) {
      _configthreadlocale(-1);
    }
    puVar5 = &DAT_140069200;
    iVar4 = _initterm_e(&DAT_1400691f8);
    if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140005090(10,puVar5,puVar13,param_4);
    }
    local_44 = DAT_1400724d8;
    param_4 = (undefined *)(ulonglong)DAT_1400724d0;
    puVar5 = &DAT_1400724e8;
    puVar13 = &DAT_140073560;
    uVar7 = FUN_140004e10(&DAT_1400724e4,&DAT_1400724e8,&DAT_140073560,DAT_1400724d0,&local_44);
    uVar3 = DAT_1400724e4;
    if (-1 < (int)uVar7) {
      lVar14 = (longlong)(int)DAT_1400724e4;
      pvVar8 = malloc(lVar14 * 8 + 8);
      pvVar1 = DAT_1400724e8;
      if (pvVar8 != (void *)0x0) {
        if ((int)uVar3 < 1) {
          lVar14 = 0;
        }
        else {
          lVar15 = 0;
          do {
            puVar12 = *(undefined8 **)((longlong)pvVar1 + lVar15 * 8);
            lVar9 = FUN_140011c10((longlong)puVar12);
            _Size = (undefined8 *)(lVar9 + 1);
            puVar10 = malloc((size_t)_Size);
            *(undefined8 **)((longlong)pvVar8 + lVar15 * 8) = puVar10;
            if (puVar10 == (undefined8 *)0x0) goto LAB_140004cb1;
            FUN_140012c40(puVar10,puVar12,(ulonglong)_Size);
            lVar15 = lVar15 + 1;
            puVar5 = puVar12;
            puVar13 = _Size;
          } while (lVar14 != lVar15);
        }
        *(undefined8 *)((longlong)pvVar8 + lVar14 * 8) = 0;
        DAT_1400724e8 = pvVar8;
        SetUnhandledExceptionFilter(FUN_140004d30);
        _initterm(&DAT_1400691d8,&DAT_1400691e0);
        FUN_140004f40();
        DAT_1400724c8 = 2;
        goto joined_r0x000140004c8f;
      }
    }
  }
LAB_140004cb1:
                    /* WARNING: Subroutine does not return */
  FUN_140005090(8,puVar5,puVar13,param_4);
}

