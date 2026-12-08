
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

ulonglong FUN_140002fe0(void)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  longlong lVar4;
  undefined8 uVar5;
  longlong *plVar6;
  ulonglong uVar7;
  uint *puVar8;
  ulonglong uVar9;
  uint unaff_EBX;
  undefined8 in_R9;
  undefined1 uVar10;
  
  lVar4 = FUN_140003230(1);
  if ((char)lVar4 == '\0') {
    FUN_1400035c0(7);
  }
  else {
    bVar1 = false;
    uVar10 = 0;
    uVar5 = FUN_1400031e0();
    unaff_EBX = (uint)uVar5 & 0xff;
    if (DAT_140006278 != 1) {
      if (DAT_140006278 == 0) {
        DAT_140006278 = 1;
        iVar3 = _initterm_e(&DAT_140004230,&DAT_140004248);
        if (iVar3 != 0) {
          return 0xff;
        }
        _initterm(&DAT_140004218,&DAT_140004228);
        DAT_140006278 = 2;
      }
      else {
        bVar1 = true;
        uVar10 = 1;
      }
      FUN_1400033b0((char)uVar5);
      plVar6 = (longlong *)FUN_1400035a0();
      if ((*plVar6 != 0) && (uVar7 = FUN_140003310((longlong)plVar6), (char)uVar7 != '\0')) {
        (*(code *)*plVar6)(0,2,0,in_R9,uVar10);
      }
      plVar6 = (longlong *)FUN_1400035b0();
      if ((*plVar6 != 0) && (uVar7 = FUN_140003310((longlong)plVar6), (char)uVar7 != '\0')) {
        _register_thread_local_exe_atexit_callback(*plVar6);
      }
      _get_initial_narrow_environment();
      __p___argv();
      puVar8 = (uint *)__p___argc();
      uVar9 = (ulonglong)*puVar8;
      uVar7 = FUN_140002450(*puVar8);
      unaff_EBX = (uint)uVar7;
      bVar2 = FUN_1400035e0();
      if (bVar2) {
        if (!bVar1) {
          _cexit();
        }
        FUN_1400033e0(CONCAT71((int7)(uVar9 >> 8),1),'\0');
        return uVar7 & 0xffffffff;
      }
      goto LAB_14000314f;
    }
  }
  FUN_1400035c0(7);
LAB_14000314f:
                    /* WARNING: Subroutine does not return */
  exit(unaff_EBX);
}

