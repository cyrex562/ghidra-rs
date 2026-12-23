
ulong FUN_010127f8(ulong param_1)

{
  int *piVar1;
  
  if (param_1 < 0xfffffffffffff001) {
    return param_1;
  }
  piVar1 = __errno_location();
  *piVar1 = -(int)param_1;
  return 0xffffffffffffffff;
}

