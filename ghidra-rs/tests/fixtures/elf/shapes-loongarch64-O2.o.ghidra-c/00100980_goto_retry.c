
ulong goto_retry(long param_1)

{
  int iVar1;
  bool bVar2;
  ulong uVar3;
  int iVar4;
  uint uVar5;
  
  iVar4 = 0;
  uVar3 = 0;
  uVar5 = 0;
  do {
    iVar1 = (int)uVar3 + iVar4;
    uVar3 = (ulong)iVar1;
    if (param_1 <= (long)uVar3) break;
    iVar4 = iVar4 + 3;
    bVar2 = uVar5 < 0x13;
    uVar5 = uVar5 + 1;
  } while (bVar2);
  return (ulong)(100 < uVar3) * (long)-iVar1 | (100 >= uVar3) * uVar3;
}

