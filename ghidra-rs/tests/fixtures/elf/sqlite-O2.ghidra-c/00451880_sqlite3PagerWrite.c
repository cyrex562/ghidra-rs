
ulong sqlite3PagerWrite(long param_1)

{
  uint uVar1;
  long lVar2;
  ulong uVar3;
  
  lVar2 = *(long *)(param_1 + 0x28);
  if (((*(byte *)(param_1 + 0x34) & 4) == 0) ||
     (*(uint *)(lVar2 + 0x20) < *(uint *)(param_1 + 0x30))) {
    uVar1 = *(uint *)(lVar2 + 0x30);
    if (uVar1 == 0) {
      if (*(uint *)(lVar2 + 0xc0) < *(uint *)(lVar2 + 0xb8)) {
        uVar3 = pagerWriteLargeSector();
        return uVar3;
      }
      uVar3 = pager_write();
      return uVar3;
    }
  }
  else {
    uVar1 = 0;
    if (*(int *)(lVar2 + 0x80) != 0) {
      uVar3 = subjournalPageIfRequired();
      return uVar3;
    }
  }
  return (ulong)uVar1;
}

