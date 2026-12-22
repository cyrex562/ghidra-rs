
ulong sqlite3ExprCodeRunJustOnce(long *param_1,long param_2,ulong param_3)

{
  int iVar1;
  uint uVar2;
  int iVar3;
  long lVar4;
  int *piVar5;
  ulong uVar6;
  long lVar7;
  undefined1 *puVar8;
  long *plVar9;
  long lVar10;
  
  uVar6 = param_3 & 0xffffffff;
  uVar2 = (uint)param_3;
  piVar5 = (int *)param_1[0xb];
  if (((piVar5 != (int *)0x0) && ((param_3 >> 0x1f & 1) != 0)) && (iVar3 = *piVar5, 0 < iVar3)) {
    plVar9 = (long *)(piVar5 + 2);
    do {
      if ((*(byte *)((long)plVar9 + 0x11) & 8) != 0) {
        lVar4 = *plVar9;
        if ((lVar4 == 0) || (param_2 == 0)) {
          if (lVar4 == param_2) {
            uVar2 = *(uint *)((long)plVar9 + 0x14);
            goto LAB_00477dbc;
          }
        }
        else {
          iVar1 = sqlite3ExprCompare_part_0(0,lVar4,param_2,0xffffffff);
          if (iVar1 == 0) {
            uVar2 = *(uint *)((long)plVar9 + 0x14);
LAB_00477dbc:
            return (ulong)uVar2;
          }
        }
      }
      plVar9 = plVar9 + 3;
    } while ((long *)(piVar5 + (ulong)(iVar3 - 1) * 6 + 8) != plVar9);
  }
  if (param_2 != 0) {
    lVar4 = exprDup(*param_1,param_2,0,0);
    if (lVar4 != 0) {
      if ((*(byte *)(lVar4 + 4) & 4) != 0) {
        plVar9 = (long *)param_1[2];
        iVar3 = (int)plVar9[0x13];
        if (iVar3 < *(int *)((long)plVar9 + 0x9c)) {
          *(int *)(plVar9 + 0x13) = iVar3 + 1;
          lVar7 = (long)iVar3;
          lVar10 = plVar9[0x12];
          *(undefined8 *)(lVar10 + lVar7 * 0x18) = 0x11;
          *(undefined8 *)(lVar10 + 8 + lVar7 * 0x18) = 0;
          *(undefined8 *)(lVar10 + 0x10 + lVar7 * 0x18) = 0;
        }
        else {
          iVar3 = growOp3(plVar9,0x11,0,0,0);
        }
        lVar10 = *param_1;
        *(undefined1 *)((long)param_1 + 0x23) = 0;
        if (*(char *)(lVar10 + 99) == '\0') {
          if ((int)uVar2 < 0) {
            uVar2 = (int)param_1[7] + 1;
            uVar6 = (ulong)uVar2;
            *(uint *)(param_1 + 7) = uVar2;
          }
          uVar2 = (uint)uVar6;
          if (param_1[2] != 0) {
            sqlite3ExprCode_part_0(param_1,lVar4,uVar6);
            lVar10 = *param_1;
          }
        }
        *(undefined1 *)((long)param_1 + 0x23) = 1;
        sqlite3ExprDeleteNN(lVar10,lVar4);
        if (iVar3 < 0) {
          iVar3 = (int)plVar9[0x13] + -1;
        }
        puVar8 = &dummy_68;
        if (*(char *)(*plVar9 + 99) == '\0') {
          puVar8 = (undefined1 *)(plVar9[0x12] + (long)iVar3 * 0x18);
        }
        *(int *)(puVar8 + 8) = (int)plVar9[0x13];
        return (ulong)uVar2;
      }
      goto LAB_00477dfb;
    }
  }
  lVar4 = 0;
LAB_00477dfb:
  piVar5 = (int *)sqlite3ExprListAppend(param_1,piVar5,lVar4);
  if (piVar5 != (int *)0x0) {
    iVar3 = *piVar5;
    lVar4 = (long)(iVar3 + -1) * 0x18;
    *(byte *)((long)piVar5 + lVar4 + 0x19) =
         *(byte *)((long)piVar5 + lVar4 + 0x19) & 0xf7 | ((byte)(param_3 >> 0x1f) & 1) << 3;
    if ((int)uVar2 < 0) {
      uVar2 = (int)param_1[7] + 1;
      *(uint *)(param_1 + 7) = uVar2;
    }
    piVar5[(long)(iVar3 + -1) * 6 + 7] = uVar2;
    uVar6 = (ulong)uVar2;
  }
  param_1[0xb] = (long)piVar5;
  return uVar6;
}

