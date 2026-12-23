
undefined4 sqlite3VdbeFrameRestore(undefined8 *param_1)

{
  undefined4 uVar1;
  undefined4 uVar2;
  long lVar3;
  int iVar4;
  long lVar5;
  undefined8 uVar6;
  long lVar7;
  undefined8 uVar8;
  long *plVar9;
  long lVar10;
  
  plVar9 = (long *)*param_1;
  lVar3 = plVar9[0x10];
  if (lVar3 != 0) {
    iVar4 = *(int *)((long)plVar9 + 0x2c);
    if (0 < iVar4) {
      lVar10 = 0;
      do {
        if (*(long *)(lVar3 + lVar10 * 8) != 0) {
          sqlite3VdbeFreeCursor(plVar9);
          lVar3 = plVar9[0x10];
          iVar4 = *(int *)((long)plVar9 + 0x2c);
          *(undefined8 *)(lVar3 + lVar10 * 8) = 0;
        }
        lVar10 = lVar10 + 1;
      } while (lVar10 < iVar4);
    }
  }
  lVar10 = param_1[2];
  lVar7 = param_1[4];
  lVar3 = *plVar9;
  *(undefined4 *)(plVar9 + 0x13) = *(undefined4 *)(param_1 + 0xb);
  lVar5 = param_1[5];
  plVar9[0x12] = lVar10;
  uVar1 = *(undefined4 *)((long)param_1 + 0x5c);
  plVar9[0x10] = lVar5;
  uVar2 = *(undefined4 *)(param_1 + 10);
  plVar9[0xe] = lVar7;
  uVar8 = param_1[8];
  *(undefined4 *)(plVar9 + 5) = uVar1;
  *(undefined4 *)((long)plVar9 + 0x2c) = uVar2;
  lVar10 = param_1[0xd];
  uVar6 = param_1[0xe];
  *(undefined8 *)(lVar3 + 0x38) = uVar8;
  plVar9[8] = lVar10;
  *(undefined8 *)(lVar3 + 0x78) = uVar6;
  sqlite3VdbeDeleteAuxData(lVar3,plVar9 + 0x25,0xffffffff,0);
  uVar1 = *(undefined4 *)((long)param_1 + 0x54);
  plVar9[0x25] = param_1[9];
  param_1[9] = 0;
  return uVar1;
}

