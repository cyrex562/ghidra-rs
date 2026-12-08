
int __cdecl FUN_00402f80(int param_1)

{
  char cVar1;
  uint3 extraout_var;
  undefined3 extraout_var_00;
  uint3 extraout_var_01;
  uint3 uVar2;
  
  if (param_1 == 0) {
    DAT_00405154 = 1;
  }
  FUN_00402bc0();
  cVar1 = FUN_004032e0();
  uVar2 = extraout_var;
  if (cVar1 != '\0') {
    cVar1 = FUN_004032e0();
    if (cVar1 != '\0') {
      return CONCAT31(extraout_var_00,1);
    }
    FUN_004032e0();
    uVar2 = extraout_var_01;
  }
  return (uint)uVar2 << 8;
}

