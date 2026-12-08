
void FUN_1400035e0(void)

{
  code *pcVar1;
  bool bVar2;
  char cVar3;
  undefined4 uVar4;
  int iVar5;
  undefined8 uVar6;
  undefined4 *puVar7;
  ulonglong uVar8;
  undefined7 extraout_var;
  
  _set_app_type(1);
  uVar6 = FUN_140003bc0();
  _set_fmode((int)uVar6);
  uVar6 = FUN_140003ba0();
  puVar7 = (undefined4 *)__p__commode();
  *puVar7 = (int)uVar6;
  uVar4 = FUN_140003900(1);
  if ((char)uVar4 != '\0') {
    FUN_140003d50();
    FUN_140003aa0(0x140003da0);
    uVar8 = FUN_140003bb0();
    iVar5 = _configure_narrow_argv(uVar8 & 0xffffffff);
    if (iVar5 == 0) {
      FUN_140003bd0();
      bVar2 = FUN_140003c30();
      if ((int)CONCAT71(extraout_var,bVar2) != 0) {
        __setusermatherr(FUN_140003ba0);
      }
      _guard_check_icall();
      _guard_check_icall();
      uVar6 = FUN_140003ba0();
      _configthreadlocale((int)uVar6);
      cVar3 = FUN_140003be0();
      if (cVar3 != '\0') {
        _initialize_narrow_environment();
      }
      FUN_140003ba0();
      uVar6 = thunk_FUN_140003ba0();
      if ((int)uVar6 == 0) {
        return;
      }
    }
  }
  FUN_140003c60(7);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

