
int FUN_1400552f0(longlong param_1,longlong param_2)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  longlong lVar4;
  
  iVar3 = *(int *)(param_1 + 0x14) - *(int *)(param_2 + 0x14);
  if (iVar3 != 0) {
    return iVar3;
  }
  lVar4 = (longlong)*(int *)(param_2 + 0x14) * 4 + 0x1c;
  do {
    uVar1 = *(uint *)(param_2 + -8 + lVar4);
    uVar2 = *(uint *)(param_1 + -8 + lVar4);
    if (uVar2 != uVar1) {
      return (uint)(uVar1 <= uVar2) * 2 + -1;
    }
    lVar4 = lVar4 + -4;
  } while (0x1c < lVar4);
  return 0;
}

