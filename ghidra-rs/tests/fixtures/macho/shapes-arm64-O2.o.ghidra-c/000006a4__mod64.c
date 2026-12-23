
ulong _mod64(ulong param_1,ulong param_2)

{
  ulong uVar1;
  
  if (param_2 != 0) {
    uVar1 = 0;
    if (param_2 != 0) {
      uVar1 = param_1 / param_2;
    }
    param_1 = param_1 - uVar1 * param_2;
  }
  return param_1;
}

