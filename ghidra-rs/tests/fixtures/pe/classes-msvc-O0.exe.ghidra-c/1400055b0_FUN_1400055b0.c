
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

uint FUN_1400055b0(void)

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
  
  lVar4 = FUN_140005820(1);
  if ((char)lVar4 == '\0') {
    FUN_140005bb0(7);
  }
  else {
    bVar1 = false;
    uVar9 = 0;
    uVar5 = FUN_1400057d0();
    unaff_EBX = (uint)uVar5 & 0xff;
    if (DAT_140009250 != 1) {
      if (DAT_140009250 == 0) {
        DAT_140009250 = 1;
        iVar3 = _initterm_e(&DAT_140007230,&DAT_140007248);
        if (iVar3 != 0) {
          return 0xff;
        }
        _initterm(&DAT_140007218,&DAT_140007228);
        DAT_140009250 = 2;
      }
      else {
        bVar1 = true;
        uVar9 = 1;
      }
      FUN_1400059a0((char)uVar5);
      plVar6 = (longlong *)FUN_140005b90();
      if ((*plVar6 != 0) && (uVar7 = FUN_140005900((longlong)plVar6), (char)uVar7 != '\0')) {
        (*(code *)*plVar6)(0,2,0,in_R9,uVar9);
      }
      plVar6 = (longlong *)FUN_140005ba0();
      if ((*plVar6 != 0) && (uVar7 = FUN_140005900((longlong)plVar6), (char)uVar7 != '\0')) {
        _register_thread_local_exe_atexit_callback(*plVar6);
      }
      _get_initial_narrow_environment();
      __p___argv();
      puVar8 = (uint *)__p___argc();
      uVar7 = (ulonglong)*puVar8;
      unaff_EBX = FUN_140001cb0(*puVar8);
      bVar2 = FUN_140005bd0();
      if (bVar2) {
        if (!bVar1) {
          _cexit();
        }
        FUN_1400059d0(CONCAT71((int7)(uVar7 >> 8),1),'\0');
        return unaff_EBX;
      }
      goto LAB_14000571f;
    }
  }
  FUN_140005bb0(7);
LAB_14000571f:
                    /* WARNING: Subroutine does not return */
  exit(unaff_EBX);
}

