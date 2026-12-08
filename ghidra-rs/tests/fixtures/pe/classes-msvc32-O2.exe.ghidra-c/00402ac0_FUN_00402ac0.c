
uint FUN_00402ac0(void)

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
  local_c = DAT_00406040 ^ 0x404d10;
  ExceptionList = &local_14;
  iVar3 = FUN_00402dd0(1);
  if ((char)iVar3 == '\0') {
                    /* WARNING: Subroutine does not return */
    FUN_004031d0();
  }
  bVar2 = false;
  local_8 = 0;
  uVar4 = FUN_00402d90();
  if (DAT_004061f4 == 1) {
                    /* WARNING: Subroutine does not return */
    FUN_004031d0();
  }
  if (DAT_004061f4 == 0) {
    DAT_004061f4 = 1;
    iVar3 = initterm_e(&DAT_00404100,&DAT_0040410c);
    if (iVar3 != 0) {
      ExceptionList = local_14;
      return 0xff;
    }
    initterm(&DAT_004040f4,&DAT_004040fc);
    DAT_004061f4 = 2;
  }
  else {
    bVar2 = true;
  }
  ___scrt_release_startup_lock((char)uVar4);
  piVar5 = (int *)FUN_004031b0();
  if (*piVar5 != 0) {
    uVar4 = FUN_00402ec0((int)piVar5);
    if ((char)uVar4 != '\0') {
      pcVar1 = (code *)*piVar5;
      uVar9 = 0;
      uVar8 = 2;
      uVar4 = 0;
      guard_check_icall();
      (*pcVar1)(uVar4,uVar8,uVar9);
    }
  }
  piVar5 = (int *)FUN_004031c0();
  if (*piVar5 != 0) {
    uVar4 = FUN_00402ec0((int)piVar5);
    if ((char)uVar4 != '\0') {
      register_thread_local_exe_atexit_callback(*piVar5);
    }
  }
  get_initial_narrow_environment();
  __p___argv();
  puVar6 = (uint *)__p___argc();
  _Code = FUN_00402200(*puVar6);
  uVar7 = FUN_004031f0();
  if ((char)uVar7 == '\0') {
                    /* WARNING: Subroutine does not return */
    exit(_Code);
  }
  if (!bVar2) {
    _cexit();
  }
  FUN_00402fc0(1,'\0');
  ExceptionList = local_14;
  return _Code;
}

