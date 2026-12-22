
uint sqlite3_db_cacheflush(long param_1)

{
  undefined8 *puVar1;
  long lVar2;
  byte bVar3;
  uint uVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  int iVar8;
  bool bVar9;
  
  iVar8 = *(int *)(param_1 + 0x28);
  if (0 < iVar8) {
    lVar5 = *(long *)(param_1 + 0x20);
    lVar7 = (long)iVar8 * 0x20 + lVar5;
    do {
      puVar1 = *(undefined8 **)(lVar5 + 8);
      if (puVar1 != (undefined8 *)0x0) {
        *(undefined8 *)(puVar1[1] + 8) = *puVar1;
      }
      lVar5 = lVar5 + 0x20;
    } while (lVar5 != lVar7);
  }
  lVar5 = 0;
  bVar3 = 0;
  while( true ) {
    while( true ) {
      while( true ) {
        if (iVar8 <= (int)lVar5) {
          return -(uint)bVar3 & 5;
        }
        lVar7 = *(long *)(lVar5 * 0x20 + *(long *)(param_1 + 0x20) + 8);
        if ((lVar7 != 0) && (*(char *)(lVar7 + 0x10) == '\x02')) break;
        lVar5 = lVar5 + 1;
      }
      lVar7 = **(long **)(lVar7 + 8);
      uVar4 = *(uint *)(lVar7 + 0x30);
      if ((*(char *)(lVar7 + 0x13) == '\0') &&
         (lVar6 = sqlite3PcacheDirtyList_isra_0(**(undefined8 **)(lVar7 + 0x118)),
         uVar4 == 0 && lVar6 != 0)) {
        do {
          lVar2 = *(long *)(lVar6 + 0x20);
          uVar4 = 0;
          bVar9 = true;
          if (*(short *)(lVar6 + 0x36) == 0) {
            uVar4 = pagerStress(lVar7);
            bVar9 = uVar4 == 0;
          }
        } while ((lVar2 != 0) && (lVar6 = lVar2, bVar9));
      }
      if (uVar4 != 5) break;
      iVar8 = *(int *)(param_1 + 0x28);
      lVar5 = lVar5 + 1;
      bVar3 = 1;
    }
    if (uVar4 != 0) break;
    iVar8 = *(int *)(param_1 + 0x28);
    lVar5 = lVar5 + 1;
  }
  return uVar4;
}

