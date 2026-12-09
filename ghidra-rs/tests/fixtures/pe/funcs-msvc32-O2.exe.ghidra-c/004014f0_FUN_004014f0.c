
int __cdecl FUN_004014f0(int param_1)

{
  char cVar1;
  uint3 extraout_var;
  undefined3 extraout_var_00;
  uint3 extraout_var_01;
  uint3 uVar2;
  
  if (param_1 == 0) {
    DAT_004030a8 = 1;
  }
  FUN_00401a70();
  cVar1 = FUN_00401850();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_00401850();
    if (cVar1 != '\0') {
      return CONCAT31(extraout_var_00,1);
    }
    FUN_00401850();
    uVar2 = extraout_var_01;
  }
  return (uint)uVar2 << 8;
}

