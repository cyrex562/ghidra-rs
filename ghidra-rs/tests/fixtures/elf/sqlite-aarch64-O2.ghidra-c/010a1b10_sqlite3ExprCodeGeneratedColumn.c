
void sqlite3ExprCodeGeneratedColumn(long *param_1,long param_2,long param_3,int param_4)

{
  int iVar1;
  char cVar2;
  ushort uVar3;
  int iVar4;
  int iVar5;
  long lVar6;
  undefined1 uVar7;
  undefined4 *puVar8;
  undefined1 *puVar9;
  int *piVar10;
  long *plVar11;
  long lVar12;
  long lVar13;
  
  plVar11 = (long *)param_1[2];
  iVar5 = (int)param_1[8] + -1;
  if ((int)param_1[8] < 1) {
    iVar4 = 0;
    uVar3 = *(ushort *)(param_3 + 0xc);
joined_r0x010a1b88:
    if (uVar3 == 0) goto LAB_010a1bc0;
LAB_010a1bb8:
    if (((*(char *)(param_2 + 0x3f) != '\0') ||
        (piVar10 = *(int **)(param_2 + 0x50), piVar10 == (int *)0x0)) ||
       (*piVar10 < (int)(uint)uVar3)) goto LAB_010a1bc0;
    lVar12 = *param_1;
    if (*(long *)(piVar10 + (ulong)(uint)uVar3 * 6 + -4) != 0) {
      lVar13 = exprDup(lVar12,*(long *)(piVar10 + (ulong)(uint)uVar3 * 6 + -4),0,0);
      cVar2 = *(char *)(lVar12 + 99);
      goto joined_r0x010a1cd4;
    }
  }
  else {
    iVar4 = (int)plVar11[0x13];
    if (*(int *)((long)plVar11 + 0x9c) <= iVar4) {
      iVar4 = growOp3(plVar11,0x16,iVar5,0,param_4);
      uVar3 = *(ushort *)(param_3 + 0xc);
      goto joined_r0x010a1b88;
    }
    puVar8 = (undefined4 *)(plVar11[0x12] + (long)iVar4 * 0x18);
    *(int *)(plVar11 + 0x13) = iVar4 + 1;
    *puVar8 = 0x16;
    puVar8[1] = iVar5;
    puVar8[2] = 0;
    puVar8[3] = param_4;
    *(undefined8 *)(puVar8 + 4) = 0;
    uVar3 = *(ushort *)(param_3 + 0xc);
    if (uVar3 != 0) goto LAB_010a1bb8;
LAB_010a1bc0:
    lVar12 = *param_1;
  }
  lVar13 = 0;
  cVar2 = *(char *)(lVar12 + 99);
joined_r0x010a1cd4:
  if (((cVar2 == '\0') && (param_1[2] != 0)) &&
     (iVar5 = sqlite3ExprCodeTarget(param_1,lVar13,param_4), iVar5 != param_4)) {
    if ((lVar13 == 0) || ((*(byte *)(lVar13 + 6) >> 5 & 1) == 0)) {
      uVar7 = 0x4f;
    }
    else {
      uVar7 = 0x4e;
    }
    lVar6 = param_1[2];
    iVar1 = *(int *)(lVar6 + 0x98);
    if (iVar1 < *(int *)(lVar6 + 0x9c)) {
      puVar9 = (undefined1 *)(*(long *)(lVar6 + 0x90) + (long)iVar1 * 0x18);
      *(int *)(lVar6 + 0x98) = iVar1 + 1;
      *puVar9 = uVar7;
      *(undefined2 *)(puVar9 + 2) = 0;
      *(int *)(puVar9 + 4) = iVar5;
      *(int *)(puVar9 + 8) = param_4;
      *(undefined4 *)(puVar9 + 0xc) = 0;
      *(undefined8 *)(puVar9 + 0x10) = 0;
      puVar9[1] = 0;
    }
    else {
      growOp3();
    }
  }
  if (lVar13 != 0) {
    sqlite3ExprDeleteNN(lVar12,lVar13);
  }
  if (0x41 < *(byte *)(param_3 + 9)) {
    iVar5 = (int)plVar11[0x13];
    if (iVar5 < *(int *)((long)plVar11 + 0x9c)) {
      puVar8 = (undefined4 *)(plVar11[0x12] + (long)iVar5 * 0x18);
      *(int *)(plVar11 + 0x13) = iVar5 + 1;
      *puVar8 = 0x5e;
      puVar8[1] = param_4;
      *(undefined8 *)(puVar8 + 2) = 1;
      *(undefined8 *)(puVar8 + 4) = 0;
    }
    else {
      iVar5 = growOp3(plVar11,0x5e,param_4,1,0);
    }
    if (*(char *)(*plVar11 + 99) == '\0') {
      if (iVar5 < 0) {
        iVar5 = (int)plVar11[0x13] + -1;
      }
      vdbeChangeP4Full(plVar11,plVar11[0x12] + (long)iVar5 * 0x18,(byte *)(param_3 + 9),1);
    }
  }
  if (iVar4 != 0) {
    if (*(char *)(*plVar11 + 99) == '\0') {
      iVar5 = (int)plVar11[0x13] + -1;
      if (-1 < iVar4) {
        iVar5 = iVar4;
      }
      puVar9 = (undefined1 *)(plVar11[0x12] + (long)iVar5 * 0x18);
    }
    else {
      puVar9 = &sqlite3VdbeGetOp_dummy;
    }
    *(int *)(puVar9 + 8) = (int)plVar11[0x13];
  }
  return;
}

