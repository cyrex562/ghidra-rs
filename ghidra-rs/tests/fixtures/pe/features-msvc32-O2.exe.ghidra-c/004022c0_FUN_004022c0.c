
int __cdecl FUN_004022c0(int param_1)

{
  int iVar1;
  
  if (0x101 < param_1) {
    if (param_1 == 1000) {
      return 3;
    }
    if (param_1 == 0x1000) {
      return 4;
    }
    iVar1 = 5;
    if (param_1 != 0x10000) {
      iVar1 = -1;
    }
    return iVar1;
  }
  if (param_1 == 0x101) {
    return 2;
  }
  if (param_1 == -7) {
    return 6;
  }
  if (param_1 == 3) {
    return 0x1e;
  }
  return (uint)(param_1 == 100) * 2 + -1;
}

