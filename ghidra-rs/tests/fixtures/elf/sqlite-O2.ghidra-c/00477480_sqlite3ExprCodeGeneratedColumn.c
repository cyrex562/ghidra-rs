
void sqlite3ExprCodeGeneratedColumn(long param_1,long param_2,long param_3,undefined4 param_4)

{
  undefined4 *puVar1;
  ushort uVar2;
  long *plVar3;
  int *piVar4;
  long lVar5;
  int iVar6;
  int iVar7;
  long lVar8;
  undefined8 uVar9;
  
  iVar7 = 0;
  plVar3 = *(long **)(param_1 + 0x10);
  if (0 < *(int *)(param_1 + 0x40)) {
    iVar7 = (int)plVar3[0x13];
    iVar6 = *(int *)(param_1 + 0x40) + -1;
    if (iVar7 < *(int *)((long)plVar3 + 0x9c)) {
      *(int *)(plVar3 + 0x13) = iVar7 + 1;
      lVar8 = (long)iVar7;
      lVar5 = plVar3[0x12];
      *(int *)(lVar5 + 4 + lVar8 * 0x18) = iVar6;
      *(undefined4 *)(lVar5 + 8 + lVar8 * 0x18) = 0;
      *(undefined4 *)(lVar5 + 0xc + lVar8 * 0x18) = param_4;
      *(undefined8 *)(lVar5 + 0x10 + lVar8 * 0x18) = 0;
      *(undefined4 *)(lVar5 + lVar8 * 0x18) = 0x16;
    }
    else {
      iVar7 = growOp3(plVar3,0x16,iVar6,0,param_4);
    }
  }
  uVar2 = *(ushort *)(param_3 + 0xc);
  if ((uVar2 != 0) && (*(char *)(param_2 + 0x3f) == '\0')) {
    piVar4 = *(int **)(param_2 + 0x50);
    uVar9 = 0;
    if (piVar4 == (int *)0x0) goto LAB_004774cf;
    if ((int)(uint)uVar2 <= *piVar4) {
      uVar9 = *(undefined8 *)(piVar4 + (long)(int)(uVar2 - 1) * 6 + 2);
      goto LAB_004774cf;
    }
  }
  uVar9 = 0;
LAB_004774cf:
  sqlite3ExprCodeCopy(param_1,uVar9,param_4);
  if ('A' < *(char *)(param_3 + 9)) {
    iVar6 = (int)plVar3[0x13];
    if (iVar6 < *(int *)((long)plVar3 + 0x9c)) {
      *(int *)(plVar3 + 0x13) = iVar6 + 1;
      puVar1 = (undefined4 *)(plVar3[0x12] + (long)iVar6 * 0x18);
      puVar1[3] = 0;
      *(undefined8 *)(puVar1 + 4) = 0;
      *puVar1 = 0x5e;
      *(ulong *)(puVar1 + 1) = CONCAT44(1,param_4);
    }
    else {
      iVar6 = growOp3(plVar3,0x5e,param_4,1,0);
    }
    if (*(char *)(*plVar3 + 99) == '\0') {
      if (iVar6 < 0) {
        iVar6 = (int)plVar3[0x13] + -1;
      }
      vdbeChangeP4Full(plVar3,plVar3[0x12] + (long)iVar6 * 0x18,param_3 + 9,1);
    }
  }
  if (iVar7 == 0) {
    return;
  }
  iVar6 = (int)plVar3[0x13];
  if (iVar7 < 0) {
    iVar7 = iVar6 + -1;
  }
  if (*(char *)(*plVar3 + 99) == '\0') {
    *(int *)(plVar3[0x12] + (long)iVar7 * 0x18 + 8) = iVar6;
  }
  else {
    DAT_004db508 = iVar6;
  }
  return;
}

