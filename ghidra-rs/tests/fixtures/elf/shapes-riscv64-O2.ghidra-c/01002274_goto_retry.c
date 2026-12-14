
ulong goto_retry(long param_1)

{
  bool bVar1;
  int iVar2;
  ulong uVar3;
  int iVar4;
  uint uVar5;
  
  gp = &__global_pointer_;
  iVar4 = 0;
  uVar3 = 0;
  uVar5 = 0;
  do {
    iVar2 = (int)uVar3 + iVar4;
    uVar3 = (ulong)iVar2;
    if (param_1 <= (long)uVar3) break;
    iVar4 = iVar4 + 3;
    bVar1 = uVar5 < 0x13;
    uVar5 = uVar5 + 1;
  } while (bVar1);
  if (100 < uVar3) {
    uVar3 = (ulong)-iVar2;
  }
  return uVar3;
}

