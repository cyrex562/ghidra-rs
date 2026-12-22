
void sqlite3CollapseDatabaseArray(long param_1)

{
  long *plVar1;
  long *plVar2;
  long lVar3;
  undefined8 *puVar4;
  undefined8 uVar5;
  long lVar6;
  int iVar7;
  int iVar8;
  long lVar9;
  
  if (*(int *)(param_1 + 0x28) < 3) {
    *(undefined4 *)(param_1 + 0x28) = 2;
  }
  else {
    lVar9 = 0x40;
    iVar8 = 2;
    iVar7 = 2;
    do {
      while( true ) {
        lVar3 = *(long *)(param_1 + 0x20);
        plVar2 = (long *)(lVar3 + lVar9);
        if (plVar2[1] != 0) break;
        if (*plVar2 != 0) {
          sqlite3DbFreeNN(param_1);
        }
        *plVar2 = 0;
        iVar7 = iVar7 + 1;
        lVar9 = lVar9 + 0x20;
        if (*(int *)(param_1 + 0x28) <= iVar7) goto LAB_0040ecc0;
      }
      if (iVar8 < iVar7) {
        lVar6 = plVar2[1];
        plVar1 = (long *)(lVar3 + (long)iVar8 * 0x20);
        *plVar1 = *plVar2;
        plVar1[1] = lVar6;
        lVar6 = plVar2[3];
        plVar1 = (long *)(lVar3 + 0x10 + (long)iVar8 * 0x20);
        *plVar1 = plVar2[2];
        plVar1[1] = lVar6;
      }
      iVar8 = iVar8 + 1;
      iVar7 = iVar7 + 1;
      lVar9 = lVar9 + 0x20;
    } while (iVar7 < *(int *)(param_1 + 0x28));
LAB_0040ecc0:
    *(int *)(param_1 + 0x28) = iVar8;
    if (iVar8 != 2) {
      return;
    }
  }
  puVar4 = *(undefined8 **)(param_1 + 0x20);
  if (puVar4 == (undefined8 *)(param_1 + 0x290)) {
    return;
  }
  uVar5 = puVar4[1];
  *(undefined8 *)(param_1 + 0x290) = *puVar4;
  *(undefined8 *)(param_1 + 0x298) = uVar5;
  uVar5 = puVar4[3];
  *(undefined8 *)(param_1 + 0x2a0) = puVar4[2];
  *(undefined8 *)(param_1 + 0x2a8) = uVar5;
  uVar5 = puVar4[5];
  *(undefined8 *)(param_1 + 0x2b0) = puVar4[4];
  *(undefined8 *)(param_1 + 0x2b8) = uVar5;
  uVar5 = puVar4[7];
  *(undefined8 *)(param_1 + 0x2c0) = puVar4[6];
  *(undefined8 *)(param_1 + 0x2c8) = uVar5;
  sqlite3DbFreeNN(param_1);
  *(undefined8 **)(param_1 + 0x20) = (undefined8 *)(param_1 + 0x290);
  return;
}

