
longlong FUN_14002e6b0(uint param_1)

{
  int iVar1;
  uint uVar2;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar2 = -param_1;
  if ((int)-param_1 < 0) {
    uVar2 = param_1;
  }
  iVar1 = 0x1f;
  if (uVar2 != 0) {
    for (; uVar2 >> iVar1 == 0; iVar1 = iVar1 + -1) {
    }
  }
  return 0;
}

