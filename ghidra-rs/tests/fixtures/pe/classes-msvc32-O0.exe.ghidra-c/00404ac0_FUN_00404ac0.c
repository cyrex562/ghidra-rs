
int __cdecl FUN_00404ac0(int param_1)

{
  char cVar1;
  uint3 extraout_var;
  undefined3 extraout_var_00;
  uint3 extraout_var_01;
  uint3 uVar2;
  
  if (param_1 == 0) {
    DAT_004081c0 = 1;
  }
  FUN_00405030();
  cVar1 = FUN_00404e10();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_00404e10();
    if (cVar1 != '\0') {
      return CONCAT31(extraout_var_00,1);
    }
    FUN_00404e10();
    uVar2 = extraout_var_01;
  }
  return (uint)uVar2 << 8;
}

