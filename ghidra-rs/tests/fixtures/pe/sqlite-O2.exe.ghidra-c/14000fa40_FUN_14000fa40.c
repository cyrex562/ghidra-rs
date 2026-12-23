
uint FUN_14000fa40(longlong param_1)

{
  if (param_1 == 0) {
    return 0;
  }
  return *(uint *)(param_1 + 0xd0) >> 2 & 3;
}

