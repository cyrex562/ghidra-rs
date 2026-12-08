
/* WARNING: Function: _guard_dispatch_icall replaced with injection: guard_dispatch_icall */

ulonglong FUN_1400013b0(void)

{
  bool bVar1;
  bool bVar2;
  int iVar3;
  longlong lVar4;
  undefined8 uVar5;
  longlong *plVar6;
  ulonglong uVar7;
  undefined8 uVar8;
  undefined8 *puVar9;
  uint *puVar10;
  ulonglong uVar11;
  uint unaff_EBX;
  undefined8 in_R9;
  
  lVar4 = FUN_1400015a0(1);
  if ((char)lVar4 == '\0') {
    FUN_140001940(7);
  }
  else {
    bVar1 = false;
    uVar5 = FUN_140001550();
    unaff_EBX = (uint)uVar5 & 0xff;
    if (DAT_1400030a0 != 1) {
      if (DAT_1400030a0 == 0) {
        DAT_1400030a0 = 1;
        iVar3 = _initterm_e(&DAT_1400021a8,&DAT_1400021c0);
        if (iVar3 != 0) {
          return 0xff;
        }
        _initterm(&DAT_140002190,&DAT_1400021a0);
        DAT_1400030a0 = 2;
      }
      else {
        bVar1 = true;
      }
      FUN_140001720((char)uVar5);
      plVar6 = (longlong *)FUN_140001920();
      if ((*plVar6 != 0) && (uVar7 = FUN_140001680((longlong)plVar6), (char)uVar7 != '\0')) {
        (*(code *)*plVar6)(0,2,0);
      }
      plVar6 = (longlong *)FUN_140001930();
      if ((*plVar6 != 0) && (uVar7 = FUN_140001680((longlong)plVar6), (char)uVar7 != '\0')) {
        _register_thread_local_exe_atexit_callback(*plVar6);
      }
      uVar8 = _get_initial_narrow_environment();
      puVar9 = (undefined8 *)__p___argv();
      uVar5 = *puVar9;
      puVar10 = (uint *)__p___argc();
      uVar11 = (ulonglong)*puVar10;
      uVar7 = FUN_140001160(*puVar10,uVar5,uVar8,in_R9);
      unaff_EBX = (uint)uVar7;
      bVar2 = FUN_140001960();
      if (bVar2) {
        if (!bVar1) {
          _cexit();
        }
        FUN_140001750(CONCAT71((int7)(uVar11 >> 8),1),'\0');
        return uVar7 & 0xffffffff;
      }
      goto LAB_14000151f;
    }
  }
  FUN_140001940(7);
LAB_14000151f:
                    /* WARNING: Subroutine does not return */
  exit(unaff_EBX);
}

