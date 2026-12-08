
uint FUN_004047b0(void)

{
  code *pcVar1;
  bool bVar2;
  int iVar3;
  undefined4 uVar4;
  int *piVar5;
  uint *puVar6;
  uint _Code;
  uint uVar7;
  undefined4 uVar8;
  undefined4 uVar9;
  void *local_14;
  code *pcStack_10;
  uint local_c;
  undefined4 local_8;
  
  local_8 = 0xfffffffe;
  pcStack_10 = __except_handler4;
  local_14 = ExceptionList;
  local_c = DAT_00408000 ^ 0x406f00;
  ExceptionList = &local_14;
  iVar3 = FUN_00404ac0(1);
  if ((char)iVar3 == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_00404ec0();
  }
  bVar2 = false;
  local_8 = 0;
  uVar4 = FUN_00404a80();
  if (DAT_004081b8 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_00404ec0();
  }
  if (DAT_004081b8 == 0) {
    DAT_004081b8 = 1;
    iVar3 = initterm_e(&DAT_00406108,&DAT_00406114);
    if (iVar3 != 0) {
      ExceptionList = local_14;
      return 0xff;
    }
    initterm(&DAT_004060fc,&DAT_00406104);
    DAT_004081b8 = 2;
  }
  else {
    bVar2 = true;
  }
  ___scrt_release_startup_lock((char)uVar4);
  piVar5 = (int *)FUN_00404ea0();
  if (*piVar5 != 0) {
    uVar4 = FUN_00404bb0((int)piVar5);
    if ((char)uVar4 != '\0') {
      pcVar1 = (code *)*piVar5;
      uVar9 = 0;
      uVar8 = 2;
      uVar4 = 0;
      guard_check_icall();
      (*pcVar1)(uVar4,uVar8,uVar9);
    }
  }
  piVar5 = (int *)FUN_00404eb0();
  if (*piVar5 != 0) {
    uVar4 = FUN_00404bb0((int)piVar5);
    if ((char)uVar4 != '\0') {
      register_thread_local_exe_atexit_callback(*piVar5);
    }
  }
  get_initial_narrow_environment();
  __p___argv();
  puVar6 = (uint *)__p___argc();
  _Code = FUN_00401bb0(*puVar6);
  uVar7 = FUN_00404ee0();
  if ((char)uVar7 == '\0') {
                    /* WARNING: Subroutine does not return */
    exit(_Code);
  }
  if (!bVar2) {
    _cexit();
  }
  FUN_00404cb0(1,'\0');
  ExceptionList = local_14;
  return _Code;
}

