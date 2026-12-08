
int __cdecl FUN_00403610(int param_1)

{
  char cVar1;
  uint3 extraout_var;
  undefined3 extraout_var_00;
  uint3 extraout_var_01;
  uint3 uVar2;
  
  if (param_1 == 0) {
    DAT_004051d4 = 1;
  }
  FUN_00403250();
  cVar1 = FUN_00403970();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_00403970();
    if (cVar1 != '\0') {
      return CONCAT31(extraout_var_00,1);
    }
    FUN_00403970();
    uVar2 = extraout_var_01;
  }
  return (uint)uVar2 << 8;
}

