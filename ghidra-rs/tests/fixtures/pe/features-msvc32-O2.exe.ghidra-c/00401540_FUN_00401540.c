
undefined4 __cdecl FUN_00401540(double param_1,double param_2)

{
  undefined4 uVar1;
  
  if (param_1 < param_2) {
    return 0xffffffff;
  }
  if (param_2 < param_1) {
    return 1;
  }
  uVar1 = 2;
  if (param_1 == param_2) {
    uVar1 = 0;
  }
  return uVar1;
}

