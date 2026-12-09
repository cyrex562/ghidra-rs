
int __cdecl FUN_00402dd0(int param_1)

{
  char cVar1;
  uint3 extraout_var;
  undefined3 extraout_var_00;
  uint3 extraout_var_01;
  uint3 uVar2;
  
  if (param_1 == 0) {
    DAT_004061fc = 1;
  }
  FUN_004026b0();
  cVar1 = FUN_00403120();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_00403120();
    if (cVar1 != '\0') {
      return CONCAT31(extraout_var_00,1);
    }
    FUN_00403120();
    uVar2 = extraout_var_01;
  }
  return (uint)uVar2 << 8;
}

