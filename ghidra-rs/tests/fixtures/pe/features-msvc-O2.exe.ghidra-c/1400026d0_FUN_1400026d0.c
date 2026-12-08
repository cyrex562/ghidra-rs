
void FUN_1400026d0(void)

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
  uVar6 = FUN_140002cb0();
  _set_fmode((int)uVar6);
  uVar6 = FUN_140002c90();
  puVar7 = (undefined4 *)__p__commode();
  *puVar7 = (int)uVar6;
  uVar4 = FUN_1400029f0(1);
  if ((char)uVar4 != '\0') {
    FUN_140002e40();
    FUN_140002b90(0x140002e90);
    uVar8 = FUN_140002ca0();
    iVar5 = _configure_narrow_argv(uVar8 & 0xffffffff);
    if (iVar5 == 0) {
      FUN_140002cc0();
      bVar2 = FUN_140002d20();
      if ((int)CONCAT71(extraout_var,bVar2) != 0) {
        __setusermatherr(FUN_140002c90);
      }
      _guard_check_icall();
      _guard_check_icall();
      uVar6 = FUN_140002c90();
      _configthreadlocale((int)uVar6);
      cVar3 = FUN_140002cd0();
      if (cVar3 != '\0') {
        _initialize_narrow_environment();
      }
      FUN_140002c90();
      uVar6 = thunk_FUN_140002c90();
      if ((int)uVar6 == 0) {
        return;
      }
    }
  }
  FUN_140002d50(7);
  pcVar1 = (code *)swi(3);
  (*pcVar1)();
  return;
}

