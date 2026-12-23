
int sqlite3GenerateIndexKey
              (long *param_1,long param_2,int param_3,int param_4,int param_5,int *param_6,
              long param_7,int param_8)

{
  byte bVar1;
  ushort uVar2;
  short sVar3;
  short sVar4;
  int iVar5;
  long lVar6;
  undefined8 uVar7;
  undefined4 *puVar8;
  uint uVar9;
  uint uVar10;
  long *plVar11;
  long lVar12;
  long lVar13;
  int iVar14;
  
  plVar11 = (long *)param_1[2];
  if (param_6 != (int *)0x0) {
    lVar6 = *(long *)(param_2 + 0x48);
    if (lVar6 == 0) {
      *param_6 = 0;
    }
    else {
      lVar13 = *param_1;
      iVar5 = *(int *)((long)param_1 + 0x44) + -1;
      *(int *)((long)param_1 + 0x44) = iVar5;
      *param_6 = iVar5;
      *(int *)(param_1 + 8) = param_3 + 1;
      iVar5 = *param_6;
      lVar6 = exprDup(lVar13,lVar6,0,0);
      if (*(char *)(lVar13 + 99) == '\0') {
        sqlite3ExprIfFalse(param_1,lVar6,iVar5,0x10);
      }
      if (lVar6 != 0) {
        sqlite3ExprDeleteNN(lVar13,lVar6);
      }
      param_7 = 0;
      *(undefined4 *)(param_1 + 8) = 0;
    }
  }
  if ((param_5 == 0) || ((*(ushort *)(param_2 + 99) >> 3 & 1) == 0)) {
    lVar6 = 0x60;
  }
  else {
    lVar6 = 0x5e;
  }
  uVar2 = *(ushort *)(param_2 + lVar6);
  uVar9 = (uint)uVar2;
  uVar10 = (uint)uVar2;
  if (uVar9 == 1) {
    if (*(char *)((long)param_1 + 0x1f) == '\0') {
      iVar5 = (int)param_1[7] + 1;
      *(int *)(param_1 + 7) = iVar5;
    }
    else {
      bVar1 = *(char *)((long)param_1 + 0x1f) - 1;
      *(byte *)((long)param_1 + 0x1f) = bVar1;
      iVar5 = *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200);
    }
  }
  else if ((int)param_1[5] < (int)uVar9) {
    iVar5 = (int)param_1[7] + 1;
    *(uint *)(param_1 + 7) = (int)param_1[7] + uVar10;
  }
  else {
    iVar5 = *(int *)((long)param_1 + 0x2c);
    *(uint *)(param_1 + 5) = (int)param_1[5] - uVar9;
    *(uint *)((long)param_1 + 0x2c) = iVar5 + uVar10;
  }
  if ((param_7 != 0) && ((iVar5 != param_8 || (*(long *)(param_7 + 0x48) != 0)))) {
    param_7 = 0;
  }
  if (uVar10 != 0) {
    lVar6 = 0;
    lVar13 = 8;
    iVar14 = iVar5;
    do {
      if (param_7 == 0) {
        sVar3 = *(short *)(*(long *)(param_2 + 8) + lVar6);
        if (sVar3 == -2) goto LAB_010b4e28;
LAB_010b4e58:
        sqlite3ExprCodeGetColumnOfTable
                  (param_1[2],*(undefined8 *)(param_2 + 0x18),param_3,(int)sVar3,iVar14);
LAB_010b4e70:
        if ((((-1 < *(short *)(*(long *)(param_2 + 8) + lVar6)) &&
             (0 < (int)*(uint *)(plVar11 + 0x13))) &&
            (lVar12 = plVar11[0x12] + (ulong)*(uint *)(plVar11 + 0x13) * 0x18,
            *(char *)(lVar12 + -0x18) == 'U')) && (*(char *)(*plVar11 + 99) == '\0')) {
          freeP4(*plVar11,*(undefined1 *)(lVar12 + -0x17),*(undefined8 *)(lVar12 + -8));
          *(undefined8 *)(lVar12 + -8) = 0;
          *(undefined2 *)(lVar12 + -0x18) = 0xb3;
        }
      }
      else {
        sVar3 = *(short *)(*(long *)(param_2 + 8) + lVar6);
        sVar4 = *(short *)(*(long *)(param_7 + 8) + lVar6);
        if ((sVar4 == -2) || (sVar4 != sVar3)) {
          if (sVar3 != -2) goto LAB_010b4e58;
LAB_010b4e28:
          uVar7 = *(undefined8 *)(*(long *)(param_2 + 0x50) + lVar13);
          *(int *)(param_1 + 8) = param_3 + 1;
          sqlite3ExprCodeCopy(param_1,uVar7,iVar14);
          *(undefined4 *)(param_1 + 8) = 0;
          goto LAB_010b4e70;
        }
      }
      lVar6 = lVar6 + 2;
      iVar14 = iVar14 + 1;
      lVar13 = lVar13 + 0x18;
    } while ((ulong)uVar2 * 2 != lVar6);
  }
  uVar9 = (uint)uVar2;
  if (param_4 != 0) {
    iVar14 = (int)plVar11[0x13];
    if (iVar14 < *(int *)((long)plVar11 + 0x9c)) {
      puVar8 = (undefined4 *)(plVar11[0x12] + (long)iVar14 * 0x18);
      *(int *)(plVar11 + 0x13) = iVar14 + 1;
      *puVar8 = 0x5f;
      puVar8[1] = iVar5;
      puVar8[2] = uVar9;
      puVar8[3] = param_4;
      *(undefined8 *)(puVar8 + 4) = 0;
    }
    else {
      growOp3(plVar11,0x5f,iVar5,(ulong)uVar2);
    }
  }
  if (uVar9 == 1) {
    if (iVar5 != 0) {
      bVar1 = *(byte *)((long)param_1 + 0x1f);
      if (bVar1 < 8) {
        *(byte *)((long)param_1 + 0x1f) = bVar1 + 1;
        *(int *)((long)param_1 + (ulong)bVar1 * 4 + 200) = iVar5;
      }
    }
  }
  else if ((int)param_1[5] < (int)uVar9) {
    *(uint *)(param_1 + 5) = uVar9;
    *(int *)((long)param_1 + 0x2c) = iVar5;
  }
  return iVar5;
}

