
bool FUN_14000cd00(longlong param_1)

{
  if (param_1 == 0) {
    return true;
  }
  return (*(byte *)(param_1 + 0xd0) & 3) != 0;
}

