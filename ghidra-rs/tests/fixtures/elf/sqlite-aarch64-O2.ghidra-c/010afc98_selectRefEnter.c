
undefined8 selectRefEnter(long param_1,long param_2)

{
  undefined4 *puVar1;
  long lVar2;
  long lVar3;
  ulong uVar4;
  ulong uVar5;
  int iVar6;
  long lVar7;
  int *piVar8;
  long *plVar9;
  
  piVar8 = *(int **)(param_2 + 0x28);
  iVar6 = *piVar8;
  if (iVar6 == 0) {
    return 0;
  }
  plVar9 = *(long **)(param_1 + 0x28);
  lVar2 = plVar9[2];
  uVar4 = plVar9[3];
  lVar3 = *plVar9;
  lVar7 = lVar2 + iVar6;
  uVar5 = lVar7 * 4;
  plVar9[2] = lVar7;
  if (uVar4 == 0) {
    uVar4 = sqlite3DbMallocRawNN(lVar3,uVar5);
  }
  else {
    if (uVar4 < *(ulong *)(lVar3 + 0x1e8)) {
      if (uVar4 < *(ulong *)(lVar3 + 0x1d8)) {
        if ((*(ulong *)(lVar3 + 0x1e0) <= uVar4) && (uVar5 <= *(ushort *)(lVar3 + 0x19e)))
        goto LAB_010afd3c;
      }
      else if (uVar5 < 0x81) goto LAB_010afd3c;
    }
    uVar4 = dbReallocFinish();
  }
  if (uVar4 == 0) {
    plVar9[2] = 0;
    return 2;
  }
  iVar6 = *piVar8;
LAB_010afd3c:
  plVar9[3] = uVar4;
  if (0 < iVar6) {
    lVar3 = 0;
    lVar7 = 0x48;
    do {
      puVar1 = (undefined4 *)((long)piVar8 + lVar7);
      lVar7 = lVar7 + 0x70;
      *(undefined4 *)(uVar4 + lVar2 * 4 + lVar3 * 4) = *puVar1;
      lVar3 = lVar3 + 1;
    } while (lVar3 < *piVar8);
  }
  return 0;
}

