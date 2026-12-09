
int FUN_004012e0(void)

{
  code *pcVar1;
  bool bVar2;
  int iVar3;
  undefined4 uVar4;
  int *piVar5;
  uint uVar6;
  undefined4 uVar7;
  undefined4 uVar8;
  void *local_14;
  code *pcStack_10;
  uint local_c;
  undefined4 local_8;
  
  local_8 = 0xfffffffe;
  pcStack_10 = __except_handler4;
  local_14 = ExceptionList;
  local_c = DAT_00403040 ^ 0x4024b8;
  ExceptionList = &local_14;
  iVar3 = FUN_00401570(1);
  if ((char)iVar3 == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_00401980();
  }
  bVar2 = false;
  local_8 = 0;
  uVar4 = FUN_00401530();
  if (DAT_004030a0 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_00401980();
  }
  if (DAT_004030a0 == 0) {
    DAT_004030a0 = 1;
    iVar3 = initterm_e(&DAT_004020c4,&DAT_004020d0);
    if (iVar3 != 0) {
      ExceptionList = local_14;
      return 0xff;
    }
    initterm(&DAT_004020b8,&DAT_004020c0);
    DAT_004030a0 = 2;
  }
  else {
    bVar2 = true;
  }
  ___scrt_release_startup_lock((char)uVar4);
  piVar5 = (int *)FUN_00401960();
  if (*piVar5 != 0) {
    uVar4 = FUN_00401660((int)piVar5);
    if ((char)uVar4 != '\0') {
      pcVar1 = (code *)*piVar5;
      uVar8 = 0;
      uVar7 = 2;
      uVar4 = 0;
      guard_check_icall();
      (*pcVar1)(uVar4,uVar7,uVar8);
    }
  }
  piVar5 = (int *)FUN_00401970();
  if (*piVar5 != 0) {
    uVar4 = FUN_00401660((int)piVar5);
    if ((char)uVar4 != '\0') {
      register_thread_local_exe_atexit_callback(*piVar5);
    }
  }
  get_initial_narrow_environment();
  __p___argv();
  piVar5 = (int *)__p___argc();
  iVar3 = FUN_00401100(*piVar5);
  uVar6 = FUN_004019a0();
  if ((char)uVar6 == '\0') {
                    /* WARNING: Subroutine does not return */
    exit(iVar3);
  }
  if (!bVar2) {
    _cexit();
  }
  FUN_00401760(1,'\0');
  ExceptionList = local_14;
  return iVar3;
}

