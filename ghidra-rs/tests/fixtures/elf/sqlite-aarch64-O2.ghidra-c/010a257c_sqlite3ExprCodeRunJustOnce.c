
uint sqlite3ExprCodeRunJustOnce(long *param_1,long param_2,uint param_3)

{
  int iVar1;
  int iVar2;
  int iVar3;
  uint uVar4;
  long lVar5;
  long lVar6;
  undefined1 *puVar7;
  undefined1 uVar8;
  int *piVar9;
  long *plVar10;
  uint *puVar11;
  
  piVar9 = (int *)param_1[0xb];
  if ((((int)param_3 < 0) && (piVar9 != (int *)0x0)) && (0 < *piVar9)) {
    iVar3 = *piVar9 + 1;
    puVar11 = (uint *)(piVar9 + 7);
    do {
      if (((*(byte *)((long)puVar11 + -3) >> 3 & 1) != 0) &&
         (iVar2 = sqlite3ExprCompare(0,*(undefined8 *)(puVar11 + -5),param_2,0xffffffff), iVar2 == 0
         )) {
        return *puVar11;
      }
      iVar3 = iVar3 + -1;
      puVar11 = puVar11 + 6;
    } while (1 < iVar3);
  }
  lVar5 = 0;
  if (((param_2 != 0) && (lVar5 = exprDup(*param_1,param_2,0,0), lVar5 != 0)) &&
     ((*(byte *)(lVar5 + 4) >> 2 & 1) != 0)) {
    plVar10 = (long *)param_1[2];
    iVar3 = (int)plVar10[0x13];
    if (iVar3 < *(int *)((long)plVar10 + 0x9c)) {
      puVar7 = (undefined1 *)(plVar10[0x12] + (long)iVar3 * 0x18);
      *(int *)(plVar10 + 0x13) = iVar3 + 1;
      *puVar7 = 0x11;
      *(undefined8 *)(puVar7 + 9) = 0;
      *(undefined8 *)(puVar7 + 1) = 0;
      *(undefined8 *)(puVar7 + 0x10) = 0;
    }
    else {
      iVar3 = growOp3(plVar10,0x11,0,0,0);
    }
    *(undefined1 *)((long)param_1 + 0x23) = 0;
    if (*(char *)(*param_1 + 99) == '\0') {
      if ((int)param_3 < 0) {
        param_3 = (int)param_1[7] + 1;
        *(uint *)(param_1 + 7) = param_3;
      }
      if ((param_1[2] != 0) &&
         (uVar4 = sqlite3ExprCodeTarget(param_1,lVar5,param_3), uVar4 != param_3)) {
        lVar6 = param_1[2];
        iVar2 = *(int *)(lVar6 + 0x98);
        uVar8 = 0x4e;
        if ((*(byte *)(lVar5 + 6) & 0x20) == 0) {
          uVar8 = 0x4f;
        }
        if (iVar2 < *(int *)(lVar6 + 0x9c)) {
          puVar7 = (undefined1 *)(*(long *)(lVar6 + 0x90) + (long)iVar2 * 0x18);
          *(int *)(lVar6 + 0x98) = iVar2 + 1;
          *puVar7 = uVar8;
          *(undefined2 *)(puVar7 + 2) = 0;
          *(uint *)(puVar7 + 4) = uVar4;
          *(uint *)(puVar7 + 8) = param_3;
          *(undefined4 *)(puVar7 + 0xc) = 0;
          *(undefined8 *)(puVar7 + 0x10) = 0;
          puVar7[1] = 0;
        }
        else {
          growOp3();
        }
      }
    }
    *(undefined1 *)((long)param_1 + 0x23) = 1;
    sqlite3ExprDeleteNN(*param_1,lVar5);
    iVar2 = (int)plVar10[0x13];
    if (*(char *)(*plVar10 + 99) != '\0') {
      DAT_0111a8a0 = iVar2;
      return param_3;
    }
    iVar1 = iVar2 + -1;
    if (-1 < iVar3) {
      iVar1 = iVar3;
    }
    *(int *)(plVar10[0x12] + (long)iVar1 * 0x18 + 8) = iVar2;
    return param_3;
  }
  if (piVar9 == (int *)0x0) {
    piVar9 = (int *)sqlite3ExprListAppendNew(*param_1,lVar5);
LAB_010a2670:
    if (piVar9 == (int *)0x0) goto LAB_010a26ac;
  }
  else {
    iVar3 = *piVar9;
    if (piVar9[1] <= iVar3) {
      piVar9 = (int *)sqlite3ExprListAppendGrow(*param_1,piVar9,lVar5);
      goto LAB_010a2670;
    }
    *piVar9 = iVar3 + 1;
    (piVar9 + (long)iVar3 * 6 + 4)[0] = 0;
    (piVar9 + (long)iVar3 * 6 + 4)[1] = 0;
    (piVar9 + (long)iVar3 * 6 + 6)[0] = 0;
    (piVar9 + (long)iVar3 * 6 + 6)[1] = 0;
    *(long *)(piVar9 + (long)iVar3 * 6 + 2) = lVar5;
  }
  iVar3 = *piVar9;
  *(byte *)((long)piVar9 + (long)iVar3 * 0x18 + 1) =
       *(byte *)((long)piVar9 + (long)iVar3 * 0x18 + 1) & 0xf7 | (byte)((param_3 >> 0x1f) << 3);
  if ((int)param_3 < 0) {
    param_3 = (int)param_1[7] + 1;
    *(uint *)(param_1 + 7) = param_3;
  }
  piVar9[(long)iVar3 * 6 + 1] = param_3;
LAB_010a26ac:
  param_1[0xb] = (long)piVar9;
  return param_3;
}

