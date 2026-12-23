
void pcache1Destroy(long *param_1)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  int iVar5;
  long lVar6;
  uint uVar7;
  long lVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  long lVar12;
  
  lVar11 = *param_1;
  if ((int)param_1[7] != 0) {
    uVar2 = *(uint *)((long)param_1 + 0x3c) >> 1;
    uVar7 = 0;
    uVar1 = *(uint *)((long)param_1 + 0x2c);
    if (*(uint *)((long)param_1 + 0x3c) <= *(uint *)((long)param_1 + 0x2c)) {
      uVar7 = uVar2;
      uVar1 = uVar2 - 1;
    }
    while( true ) {
      lVar12 = param_1[8];
      lVar6 = *(long *)(lVar12 + (ulong)uVar7 * 8);
      while (lVar6 != 0) {
        lVar9 = param_1[7];
        *(undefined8 *)(lVar12 + (ulong)uVar7 * 8) = *(undefined8 *)(lVar6 + 0x18);
        lVar8 = *(long *)(lVar6 + 0x28);
        *(int *)(param_1 + 7) = (int)lVar9 + -1;
        if (lVar8 != 0) {
          lVar10 = *(long *)(lVar6 + 0x20);
          lVar9 = *(long *)(lVar6 + 0x30);
          iVar5 = *(int *)(lVar10 + 0x34);
          *(long *)(lVar9 + 0x28) = lVar8;
          *(long *)(lVar8 + 0x30) = lVar9;
          *(undefined8 *)(lVar6 + 0x28) = 0;
          *(int *)(lVar10 + 0x34) = iVar5 + -1;
        }
        pcache1FreePage();
        lVar6 = *(long *)(lVar12 + (ulong)uVar7 * 8);
      }
      if (uVar7 == uVar1) break;
      uVar2 = *(uint *)((long)param_1 + 0x3c);
      uVar4 = 0;
      if (uVar2 != 0) {
        uVar4 = (uVar7 + 1) / uVar2;
      }
      uVar7 = (uVar7 + 1) - uVar4 * uVar2;
    }
  }
  iVar5 = *(int *)(lVar11 + 8) - *(int *)((long)param_1 + 0x24);
  iVar3 = *(int *)(lVar11 + 0xc) - (int)param_1[4];
  *(int *)(lVar11 + 8) = iVar5;
  *(int *)(lVar11 + 0xc) = iVar3;
  *(int *)(lVar11 + 0x10) = (iVar5 - iVar3) + 10;
  pcache1EnforceMaxPage(param_1);
  lVar11 = param_1[10];
  if (lVar11 != 0) {
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(lVar11);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar11);
  }
  lVar11 = param_1[8];
  if (lVar11 != 0) {
    if (sqlite3Config != 0) {
      iVar5 = (*DAT_01118580)(lVar11);
      sqlite3Stat = sqlite3Stat - iVar5;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar11);
  }
  if (sqlite3Config != 0) {
    iVar5 = (*DAT_01118580)(param_1);
    sqlite3Stat = sqlite3Stat - iVar5;
    DAT_0111a540 = DAT_0111a540 + -1;
  }
                    /* WARNING: Could not recover jumptable at 0x010f43d4. Too many branches */
                    /* WARNING: Treating indirect jump as call */
  (*DAT_01118570)(param_1);
  return;
}

