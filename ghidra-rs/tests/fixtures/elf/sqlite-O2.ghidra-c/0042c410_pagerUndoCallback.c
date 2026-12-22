
int pagerUndoCallback(long param_1)

{
  int iVar1;
  long lVar2;
  
  lVar2 = sqlite3PagerLookup();
  if (lVar2 != 0) {
    if (*(short *)(lVar2 + 0x36) != 1) {
      iVar1 = readDbPage();
      if (iVar1 == 0) {
        (**(code **)(param_1 + 0x100))(lVar2);
      }
      sqlite3PagerUnrefNotNull(lVar2);
      goto LAB_0042c45a;
    }
    sqlite3PcacheDrop(lVar2);
  }
  iVar1 = 0;
LAB_0042c45a:
  for (lVar2 = *(long *)(param_1 + 0x70); lVar2 != 0; lVar2 = *(long *)(lVar2 + 0x40)) {
    *(undefined4 *)(lVar2 + 0x18) = 1;
  }
  return iVar1;
}

