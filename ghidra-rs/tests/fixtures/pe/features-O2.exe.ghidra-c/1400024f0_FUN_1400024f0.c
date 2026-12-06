
/* WARNING: Removing unreachable block (ram,0x00014000286c) */
/* WARNING: Removing unreachable block (ram,0x00014000269c) */
/* WARNING: Removing unreachable block (ram,0x0001400026a4) */

uint FUN_1400024f0(undefined8 param_1,undefined8 param_2,undefined8 param_3,undefined8 param_4)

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
  bVar17 = DAT_140038210 == (void *)0x0;
  if (bVar17) {
    DAT_140038210 = pvVar1;
  }
  else {
    pvVar8 = DAT_140038210;
  }
  UNLOCK();
  if (StackBase != pvVar8 && !bVar17) {
    do {
      Sleep(1000);
      pvVar8 = (void *)0x0;
      LOCK();
      bVar17 = DAT_140038210 == (void *)0x0;
      if (bVar17) {
        DAT_140038210 = pvVar1;
      }
      else {
        pvVar8 = DAT_140038210;
      }
      UNLOCK();
    } while ((!bVar17) && (pvVar1 != pvVar8));
  }
  if (DAT_140038218 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_140002c50(0x1f,param_2,param_3,param_4);
  }
  if (DAT_140038218 != 0) {
    DAT_140039248 = '\x01';
joined_r0x00014000284f:
    if (bVar17) {
      LOCK();
      DAT_140038210 = (void *)0x0;
      UNLOCK();
    }
    tls_callback_0(0,2);
    uVar7 = DAT_140039240;
    puVar5 = (undefined8 *)FUN_140002c40();
    *puVar5 = uVar7;
    uVar3 = FUN_140001d00(DAT_140038234,(longlong)DAT_140038238);
    if (DAT_140039260 == 0) {
                    /* WARNING: Subroutine does not return */
      exit(uVar3);
    }
    if (DAT_140039248 == '\0') {
      _cexit();
    }
    return uVar3;
  }
  DAT_140038218 = 1;
  _File = (FILE *)__acrt_iob_func(2);
  puVar5 = (undefined8 *)0x0;
  puVar13 = (undefined8 *)0x4;
  uVar14 = 0;
  setvbuf(_File,(char *)0x0,4,0);
  pcVar11 = FUN_1400028d0;
  iVar4 = _crt_atexit();
  if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
    abort();
  }
  FUN_140002d10(pcVar11,puVar5,puVar13,uVar14);
  _set_invalid_parameter_handler(FUN_1400028e0);
  FUN_140002c90();
  DAT_1400381cc = 1;
  DAT_1400381d0 = 1;
  DAT_1400381d4 = 1;
  DAT_140039260 = 0;
  _set_app_type(2 - (uint)(DAT_1400381c8 == 0));
  uVar2 = DAT_140038224;
  puVar6 = (undefined4 *)__p__fmode();
  *puVar6 = uVar2;
  uVar2 = DAT_14003821c;
  puVar6 = (undefined4 *)__p__commode();
  *puVar6 = uVar2;
  uVar7 = FUN_140003220();
  if (-1 < (int)uVar7) {
    if (DAT_140038004 == 1) {
      FUN_140002c20(FUN_140002ca0);
    }
    if (DAT_140038010 == -1) {
      _configthreadlocale(-1);
    }
    puVar5 = &DAT_140034980;
    iVar4 = _initterm_e(&DAT_140034978);
    if (iVar4 != 0) {
                    /* WARNING: Subroutine does not return */
      FUN_140002c50(10,puVar5,puVar13,uVar14);
    }
    local_44 = DAT_140038228;
    uVar14 = (ulonglong)DAT_140038220;
    puVar5 = &DAT_140038238;
    puVar13 = &DAT_140039240;
    uVar7 = FUN_1400029d0(&DAT_140038234,&DAT_140038238,&DAT_140039240,DAT_140038220,&local_44);
    uVar3 = DAT_140038234;
    if (-1 < (int)uVar7) {
      lVar15 = (longlong)(int)DAT_140038234;
      pvVar8 = malloc(lVar15 * 8 + 8);
      pvVar1 = DAT_140038238;
      if (pvVar8 != (void *)0x0) {
        if ((int)uVar3 < 1) {
          lVar15 = 0;
        }
        else {
          lVar16 = 0;
          do {
            puVar12 = *(undefined8 **)((longlong)pvVar1 + lVar16 * 8);
            lVar9 = FUN_140003350((longlong)puVar12);
            _Size = (undefined8 *)(lVar9 + 1);
            puVar10 = malloc((size_t)_Size);
            *(undefined8 **)((longlong)pvVar8 + lVar16 * 8) = puVar10;
            if (puVar10 == (undefined8 *)0x0) goto LAB_140002871;
            FUN_140004380(puVar10,puVar12,(ulonglong)_Size);
            lVar16 = lVar16 + 1;
            puVar5 = puVar12;
            puVar13 = _Size;
          } while (lVar15 != lVar16);
        }
        *(undefined8 *)((longlong)pvVar8 + lVar15 * 8) = 0;
        DAT_140038238 = pvVar8;
        SetUnhandledExceptionFilter(FUN_1400028f0);
        _initterm(&DAT_140034958,&DAT_140034960);
        FUN_140002b00();
        DAT_140038218 = 2;
        goto joined_r0x00014000284f;
      }
    }
  }
LAB_140002871:
                    /* WARNING: Subroutine does not return */
  FUN_140002c50(8,puVar5,puVar13,uVar14);
}

