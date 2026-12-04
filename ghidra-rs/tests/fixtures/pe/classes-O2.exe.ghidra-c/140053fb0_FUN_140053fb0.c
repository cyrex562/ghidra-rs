
int FUN_140053fb0(longlong param_1)

{
  uint uVar1;
  int iVar2;
  int iVar3;
  uint *puVar4;
  
  if ((longlong)*(int *)(param_1 + 0x14) < 1) {
    return 0;
  }
  puVar4 = (uint *)(param_1 + 0x18);
  iVar3 = 0;
  do {
    uVar1 = *puVar4;
    if (uVar1 != 0) {
      iVar2 = 0;
      for (; (uVar1 & 1) == 0; uVar1 = uVar1 >> 1 | 0x80000000) {
        iVar2 = iVar2 + 1;
      }
      return iVar3 + iVar2;
    }
    iVar3 = iVar3 + 0x20;
    puVar4 = puVar4 + 1;
  } while (puVar4 < (uint *)(param_1 + (longlong)*(int *)(param_1 + 0x14) * 4 + 0x18));
  return iVar3;
}

