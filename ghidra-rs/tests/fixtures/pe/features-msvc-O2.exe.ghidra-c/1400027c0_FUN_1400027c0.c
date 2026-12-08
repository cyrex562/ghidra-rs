
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

uint FUN_1400027c0(void)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  longlong lVar4;
  undefined8 uVar5;
  longlong *plVar6;
  ulonglong uVar7;
  uint *puVar8;
  uint unaff_EBX;
  undefined8 in_R9;
  undefined1 uVar9;
  
  lVar4 = FUN_1400029b0(1);
  if ((char)lVar4 == '\0') {
    FUN_140002d50(7);
  }
  else {
    bVar1 = false;
    uVar9 = 0;
    uVar5 = FUN_140002960();
    unaff_EBX = (uint)uVar5 & 0xff;
    if (DAT_140006228 != 1) {
      if (DAT_140006228 == 0) {
        DAT_140006228 = 1;
        iVar3 = _initterm_e(&DAT_1400041d8,&DAT_1400041f0);
        if (iVar3 != 0) {
          return 0xff;
        }
        _initterm(&DAT_1400041c0,&DAT_1400041d0);
        DAT_140006228 = 2;
      }
      else {
        bVar1 = true;
        uVar9 = 1;
      }
      FUN_140002b30((char)uVar5);
      plVar6 = (longlong *)FUN_140002d30();
      if ((*plVar6 != 0) && (uVar7 = FUN_140002a90((longlong)plVar6), (char)uVar7 != '\0')) {
        (*(code *)*plVar6)(0,2,0,in_R9,uVar9);
      }
      plVar6 = (longlong *)FUN_140002d40();
      if ((*plVar6 != 0) && (uVar7 = FUN_140002a90((longlong)plVar6), (char)uVar7 != '\0')) {
        _register_thread_local_exe_atexit_callback(*plVar6);
      }
      _get_initial_narrow_environment();
      plVar6 = (longlong *)__p___argv();
      lVar4 = *plVar6;
      puVar8 = (uint *)__p___argc();
      uVar7 = (ulonglong)*puVar8;
      unaff_EBX = FUN_140001710(*puVar8,lVar4);
      bVar2 = FUN_140002d70();
      if (bVar2) {
        if (!bVar1) {
          _cexit();
        }
        FUN_140002b60(CONCAT71((int7)(uVar7 >> 8),1),'\0');
        return unaff_EBX;
      }
      goto LAB_14000292f;
    }
  }
  FUN_140002d50(7);
LAB_14000292f:
                    /* WARNING: Subroutine does not return */
  exit(unaff_EBX);
}

