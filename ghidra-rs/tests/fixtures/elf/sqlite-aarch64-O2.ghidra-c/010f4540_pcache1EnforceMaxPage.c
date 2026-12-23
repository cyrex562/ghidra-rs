
void pcache1EnforceMaxPage(long *param_1)

{
  long *plVar1;
  long lVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  int iVar6;
  long lVar7;
  long *plVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  
  lVar11 = *param_1;
  while ((*(uint *)(lVar11 + 8) < *(uint *)(lVar11 + 0x14) &&
         (lVar7 = *(long *)(lVar11 + 0x48), *(short *)(lVar7 + 0x16) == 0))) {
    lVar2 = *(long *)(lVar7 + 0x20);
    lVar9 = *(long *)(lVar7 + 0x28);
    uVar3 = *(uint *)(lVar7 + 0x10);
    lVar10 = *(long *)(lVar7 + 0x30);
    uVar4 = *(uint *)(lVar2 + 0x3c);
    *(long *)(lVar10 + 0x28) = lVar9;
    *(long *)(lVar9 + 0x30) = lVar10;
    uVar5 = 0;
    if (uVar4 != 0) {
      uVar5 = uVar3 / uVar4;
    }
    *(undefined8 *)(lVar7 + 0x28) = 0;
    *(int *)(lVar2 + 0x34) = *(int *)(lVar2 + 0x34) + -1;
    plVar1 = (long *)(*(long *)(lVar2 + 0x40) + (ulong)(uVar3 - uVar5 * uVar4) * 8);
    do {
      plVar8 = plVar1;
      lVar9 = *plVar8;
      plVar1 = (long *)(lVar9 + 0x18);
    } while (lVar9 != lVar7);
    iVar6 = *(int *)(lVar2 + 0x38);
    *plVar8 = *plVar1;
    *(int *)(lVar2 + 0x38) = iVar6 + -1;
    pcache1FreePage();
  }
  if (((int)param_1[7] == 0) && (lVar11 = param_1[10], lVar11 != 0)) {
    if (sqlite3Config != 0) {
      iVar6 = (*DAT_01118580)(lVar11);
      sqlite3Stat = sqlite3Stat - iVar6;
      DAT_0111a540 = DAT_0111a540 + -1;
    }
    (*DAT_01118570)(lVar11);
    param_1[9] = 0;
    param_1[10] = 0;
  }
  return;
}

