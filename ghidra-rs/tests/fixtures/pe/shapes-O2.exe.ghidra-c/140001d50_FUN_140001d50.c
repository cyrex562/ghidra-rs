
/* WARNING: Removing unreachable block (ram,0x0001400020cc) */
/* WARNING: Removing unreachable block (ram,0x000140001efc) */
/* WARNING: Removing unreachable block (ram,0x000140001f04) */

uint FUN_140001d50(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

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
  ulonglong uVar14;
  longlong lVar15;
  longlong lVar16;
  bool bVar17;
  undefined4 local_44;
  
  pvVar1 = StackBase;
  pvVar8 = (void *)0x0;
  LOCK();
  bVar17 = DAT_1400370f8 == (void *)0x0;
  if (bVar17) {
    DAT_1400370f8 = pvVar1;
  }
  else {
    pvVar8 = DAT_1400370f8;
  }
  UNLOCK();
  if (StackBase != pvVar8 && !bVar17) {
    do {
      Sleep(1000);
      pvVar8 = (void *)0x0;
      LOCK();
      bVar17 = DAT_1400370f8 == (void *)0x0;
      if (bVar17) {
        DAT_1400370f8 = pvVar1;
      }
      else {
        pvVar8 = DAT_1400370f8;
      }
      UNLOCK();
    } while ((!bVar17) && (pvVar1 != pvVar8));
  }
  if (DAT_140037100 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_1400024b0(0x1f,param_2,param_3,param_4);
  }
  if (DAT_140037100 != 0) {
    DAT_140038148 = '\x01';
joined_r0x0001400020af:
    if (bVar17) {
      LOCK();
      DAT_1400370f8 = (void *)0x0;
      UNLOCK();
    }
    tls_callback_0(0,2);
    uVar7 = DAT_140038140;
    puVar5 = (undefined8 *)FUN_1400024a0();
    *puVar5 = uVar7;
    uVar3 = FUN_140001970(DAT_14003711c,(longlong)DAT_140037120);
    if (DAT_140038160 == 0) {
                    /* WARNING: Subroutine does not return */
      exit(uVar3);
    }
    if (DAT_140038148 == '\0') {
      _cexit();
    }
    return uVar3;
  }
  DAT_140037100 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar5 = (undefined8 *)0x0;
  puVar13 = (undefined8 *)0x4;
  uVar14 = 0;
  setvbuf(_File,(char *)0x0,4,0);
  pcVar11 = FUN_140002130;
  iVar4 = _crt_atexit();
  if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_140002570(pcVar11,puVar5,puVar13,uVar14);
  _set_invalid_parameter_handler(FUN_140002140);
  FUN_1400024f0();
  DAT_1400370b8 = 1;
  DAT_1400370bc = 1;
  DAT_1400370c0 = 1;
  DAT_140038160 = 0;
  _set_app_type(2 - (uint)(DAT_1400370b4 == 0));
  uVar2 = DAT_14003710c;
  puVar6 = (undefined4 *)__p__fmode();
  *puVar6 = uVar2;
  uVar2 = DAT_140037104;
  puVar6 = (undefined4 *)__p__commode();
  *puVar6 = uVar2;
  uVar7 = FUN_140002a80();
  if (-1 < (int)uVar7) {
    if (DAT_14003705c == 1) {
      FUN_140002480(FUN_140002500);
    }
    if (DAT_140037068 == -1) {
      _configthreadlocale(-1);
    }
    puVar5 = &DAT_140033610;
    iVar4 = _initterm_e(&DAT_140033608);
    if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_1400024b0(10,puVar5,puVar13,uVar14);
    }
    local_44 = DAT_140037110;
    uVar14 = (ulonglong)DAT_140037108;
    puVar5 = &DAT_140037120;
    puVar13 = &DAT_140038140;
    uVar7 = FUN_140002230(&DAT_14003711c,&DAT_140037120,&DAT_140038140,DAT_140037108,&local_44);
    uVar3 = DAT_14003711c;
    if (-1 < (int)uVar7) {
      lVar15 = (longlong)(int)DAT_14003711c;
      pvVar8 = malloc(lVar15 * 8 + 8);
      pvVar1 = DAT_140037120;
      if (pvVar8 != (void *)0x0) {
        if ((int)uVar3 < 1) {
          lVar15 = 0;
        }
        else {
          lVar16 = 0;
          do {
            puVar12 = *(undefined8 **)((longlong)pvVar1 + lVar16 * 8);
            lVar9 = FUN_140002b00((longlong)puVar12);
            _Size = (undefined8 *)(lVar9 + 1);
            puVar10 = malloc((size_t)_Size);
            *(undefined8 **)((longlong)pvVar8 + lVar16 * 8) = puVar10;
            if (puVar10 == (undefined8 *)0x0) goto LAB_1400020d1;
            FUN_140003b30(puVar10,puVar12,(ulonglong)_Size);
            lVar16 = lVar16 + 1;
            puVar5 = puVar12;
            puVar13 = _Size;
          } while (lVar15 != lVar16);
        }
        *(undefined8 *)((longlong)pvVar8 + lVar15 * 8) = 0;
        DAT_140037120 = pvVar8;
        SetUnhandledExceptionFilter(FUN_140002150);
        _initterm(&DAT_1400335e8,&DAT_1400335f0);
        FUN_140002360();
        DAT_140037100 = 2;
        goto joined_r0x0001400020af;
      }
    }
  }
LAB_1400020d1:
                    /* WARNING: Subroutine does not return */
  FUN_1400024b0(8,puVar5,puVar13,uVar14);
}

