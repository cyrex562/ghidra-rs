
uint FUN_14000fa20(longlong param_1)

{
  if (param_1 == 0) {
    return 1;
  }
  return *(uint *)(param_1 + 0xd0) >> 7 & 1;
}

