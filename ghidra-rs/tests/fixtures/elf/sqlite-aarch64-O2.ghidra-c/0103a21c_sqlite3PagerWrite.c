
ulong sqlite3PagerWrite(long param_1)

{
  uint uVar1;
  ulong uVar2;
  long lVar3;
  
  lVar3 = *(long *)(param_1 + 0x28);
  if (((*(ushort *)(param_1 + 0x34) >> 2 & 1) == 0) ||
     (*(uint *)(lVar3 + 0x20) < *(uint *)(param_1 + 0x30))) {
    uVar1 = *(uint *)(lVar3 + 0x30);
    if (uVar1 == 0) {
      if (*(uint *)(lVar3 + 0xc0) < *(uint *)(lVar3 + 0xb8)) {
        uVar2 = pagerWriteLargeSector();
        return uVar2;
      }
      uVar2 = pager_write();
      return uVar2;
    }
  }
  else {
    uVar1 = 0;
    if (*(int *)(lVar3 + 0x80) != 0) {
      uVar2 = subjournalPageIfRequired();
      return uVar2;
    }
  }
  return (ulong)uVar1;
}

