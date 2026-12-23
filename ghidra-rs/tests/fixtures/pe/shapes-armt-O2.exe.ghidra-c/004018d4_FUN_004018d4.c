
/* WARNING: Removing unreachable block (ram,0x00401a4a) */
/* WARNING: Removing unreachable block (ram,0x00401a54) */
/* WARNING: Removing unreachable block (ram,0x00401c6a) */
/* WARNING: Removing unreachable block (ram,0x00401c72) */

uint FUN_004018d4(void)

{
  bool bVar1;
  int iVar2;
  FILE *_File;
  int iVar3;
  undefined4 uVar4;
  void *pvVar5;
  undefined8 *puVar6;
  undefined4 *puVar7;
  uint _Code;
  undefined4 *unaff_r4;
  int unaff_r5;
  undefined4 unaff_r6;
  undefined8 *puVar8;
  undefined4 *unaff_r7;
  undefined1 *unaff_r8;
  undefined4 *unaff_r9;
  undefined4 *puVar9;
  undefined4 *unaff_r10;
  undefined4 unaff_r11;
  undefined4 unaff_lr;
  undefined4 in_cr0;
  undefined4 in_cr13;
  
  DAT_00437094 = 1;
  while( true ) {
    *(undefined4 *)((int)register0x00000054 + -4) = unaff_lr;
    *(undefined4 *)((int)register0x00000054 + -8) = unaff_r11;
    *(undefined4 **)((int)register0x00000054 + -0xc) = unaff_r10;
    *(undefined4 **)((int)register0x00000054 + -0x10) = unaff_r9;
    *(undefined1 **)((int)register0x00000054 + -0x14) = unaff_r8;
    *(undefined4 **)((int)register0x00000054 + -0x18) = unaff_r7;
    *(undefined4 *)((int)register0x00000054 + -0x1c) = unaff_r6;
    *(int *)((int)register0x00000054 + -0x20) = unaff_r5;
    *(undefined4 **)((int)register0x00000054 + -0x24) = unaff_r4;
    iVar3 = DAT_004370c4;
    iVar2 = coprocessor_movefromRt(0xf,0,2,in_cr13,in_cr0);
    iVar2 = *(int *)(iVar2 + 4);
    unaff_r4 = &DAT_004370c4;
    ExclusiveAccess(0x4370c4);
    if (DAT_004370c4 == 0) {
      DataMemoryBarrier(0x1b);
      while (bVar1 = (bool)hasExclusiveAccess(0x4370c4), !bVar1) {
        ExclusiveAccess(0x4370c4);
      }
      unaff_r5 = 1;
      DAT_004370c4 = iVar2;
    }
    else {
      unaff_r5 = 0;
      ClearExclusiveLocal();
    }
    DataMemoryBarrier(0x1b);
    while ((unaff_r5 == 0 && (iVar2 != iVar3))) {
      Sleep(1000);
      iVar3 = DAT_004370c4;
      ExclusiveAccess(0x4370c4);
      if (DAT_004370c4 == 0) {
        DataMemoryBarrier(0x1b);
        while (bVar1 = (bool)hasExclusiveAccess(0x4370c4), !bVar1) {
          ExclusiveAccess(0x4370c4);
        }
        unaff_r5 = 1;
        DAT_004370c4 = iVar2;
      }
      else {
        unaff_r5 = 0;
        ClearExclusiveLocal();
      }
      DataMemoryBarrier(0x1b);
    }
    unaff_r10 = &DAT_004370c8;
    if (DAT_004370c8 == 1) goto LAB_00401c7c;
    unaff_r8 = &DAT_004370f0;
    unaff_r9 = &DAT_00437100;
    if (DAT_004370c8 != 0) {
      DAT_004370f0 = '\x01';
      goto joined_r0x004019a6;
    }
    DAT_004370c8 = 1;
    _File = (FILE *)__acrt_iob_func(2);
    setvbuf(_File,(char *)0x0,4,0);
    iVar3 = crt_atexit(0x401cbb);
    if (iVar3 != 0) {
                    /* WARNING: Subroutine does not return */
      abort();
    }
    FUN_00401f94();
    _set_invalid_parameter_handler((_invalid_parameter_handler)&LAB_00401cca_1);
    _fpreset();
    DAT_004370a0 = 1;
    DAT_0043709c = 1;
    DAT_00437098 = 1;
    DAT_00437100 = 0;
    uVar4 = 2;
    if (DAT_00437094 == 0) {
      uVar4 = 1;
    }
    set_app_type(uVar4);
    uVar4 = DAT_004370d4;
    unaff_r7 = &DAT_004370cc;
    puVar7 = (undefined4 *)__p__fmode();
    *puVar7 = uVar4;
    unaff_r6 = DAT_004370cc;
    puVar7 = (undefined4 *)__p__commode();
    *puVar7 = unaff_r6;
    iVar3 = FUN_004022f8();
    if (iVar3 < 0) goto LAB_00401c76;
    if (DAT_0043705c == 1) {
      FUN_00401eec(0x401f41);
    }
    if (DAT_00437064 == -1) {
      _configthreadlocale(-1);
    }
    iVar3 = initterm_e(&DAT_00433a58,&DAT_00433a5c);
    if (iVar3 == 0) break;
    FUN_00401f1c(10);
    *(undefined4 *)((int)register0x00000054 + -0x3c) = 0x401c91;
    *(undefined1 **)((int)register0x00000054 + -0x40) = (undefined1 *)((int)register0x00000054 + -8)
    ;
    DAT_00437094 = 0;
    unaff_r11 = *(undefined4 *)((int)register0x00000054 + -0x40);
    unaff_lr = *(undefined4 *)((int)register0x00000054 + -0x3c);
    register0x00000054 = (BADSPACEBASE *)((int)register0x00000054 + -0x38);
  }
  *(int **)((int)register0x00000054 + -0x34) = &DAT_004370c8;
  iVar3 = DAT_004370d0;
  *(undefined4 *)((int)register0x00000054 + -0x28) = DAT_004370d8;
  *(undefined1 **)((int)register0x00000054 + -0x38) =
       (undefined1 *)((int)register0x00000054 + -0x28);
  iVar3 = FUN_00401d80(&DAT_004370e4,&DAT_004370e8,&DAT_004370ec,iVar3,
                       *(undefined4 **)((int)register0x00000054 + -0x38));
  if (-1 < iVar3) {
    *(uint *)((int)register0x00000054 + -0x2c) = DAT_004370e4;
    pvVar5 = malloc(DAT_004370e4 * 4 + 4);
    *(void **)((int)register0x00000054 + -0x30) = pvVar5;
    if (pvVar5 != (void *)0x0) {
      iVar3 = *(int *)((int)register0x00000054 + -0x2c);
      if (iVar3 < 1) {
        iVar3 = 0;
      }
      else {
        puVar9 = *(undefined4 **)((int)register0x00000054 + -0x30);
        puVar7 = DAT_004370e8;
        do {
          puVar8 = (undefined8 *)*puVar7;
          iVar2 = FUN_00402358((int)puVar8);
          puVar6 = malloc(iVar2 + 1U);
          *puVar9 = puVar6;
          if (puVar6 == (undefined8 *)0x0) goto LAB_00401c76;
          FUN_00402dd0(puVar6,puVar8,iVar2 + 1U);
          puVar9 = puVar9 + 1;
          iVar3 = iVar3 + -1;
          puVar7 = puVar7 + 1;
        } while (iVar3 != 0);
        iVar3 = *(int *)((int)register0x00000054 + -0x2c);
      }
      DAT_004370e8 = *(undefined4 **)((int)register0x00000054 + -0x30);
      DAT_004370e8[iVar3] = 0;
      SetUnhandledExceptionFilter(FUN_00401cd4 + 1);
      initterm(&DAT_00433a48,&DAT_00433a4c);
      FUN_00401e36();
      **(undefined4 **)((int)register0x00000054 + -0x34) = 2;
joined_r0x004019a6:
      if (unaff_r5 != 0) {
        DataMemoryBarrier(0x1b);
        do {
          ExclusiveAccess(0x4370c4);
          bVar1 = (bool)hasExclusiveAccess(0x4370c4);
        } while (!bVar1);
        DAT_004370c4 = 0;
        DataMemoryBarrier(0x1b);
      }
      tls_callback_0((undefined4 *)0x0,2);
      uVar4 = DAT_004370ec;
      puVar7 = (undefined4 *)FUN_00401f04();
      *puVar7 = uVar4;
      _Code = FUN_00401610(DAT_004370e4,(int)DAT_004370e8);
      if (DAT_00437100 != 0) {
        if (DAT_004370f0 == '\0') {
          _cexit();
        }
        return _Code;
      }
      goto LAB_00401c82;
    }
  }
LAB_00401c76:
  FUN_00401f1c(8);
LAB_00401c7c:
  _Code = FUN_00401f1c(0x1f);
LAB_00401c82:
                    /* WARNING: Subroutine does not return */
  exit(_Code);
}

