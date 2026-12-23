
void sqlite3ExprCodeExprList(long param_1,int *param_2,int param_3,int param_4,uint param_5)

{
  int iVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  undefined1 uVar5;
  int iVar6;
  long lVar7;
  char *pcVar8;
  undefined1 *puVar9;
  long *plVar10;
  int iVar11;
  int iVar12;
  ushort *puVar13;
  undefined1 auStack_90 [8];
  code *local_88;
  code *pcStack_80;
  short local_6c;
  undefined4 local_68;
  
  iVar11 = *param_2;
  if (0 < iVar11) {
    plVar10 = *(long **)(param_1 + 0x10);
    uVar3 = param_5 & 0xfd;
    if (*(char *)(param_1 + 0x23) != '\0') {
      uVar3 = param_5;
    }
    iVar12 = 0;
    puVar13 = (ushort *)(param_2 + 7);
    uVar4 = param_5 & 1 ^ 0x4f;
    uVar3 = uVar3 & 0xff;
    do {
      lVar7 = *(long *)(puVar13 + -10);
      uVar5 = (undefined1)uVar4;
      if (((uVar3 >> 2 & 1) == 0) || (*puVar13 == 0)) {
        if ((uVar3 >> 1 & 1) != 0) {
          local_68 = 0;
          local_6c = 2;
          local_88 = exprNodeIsConstant;
          pcStack_80 = sqlite3SelectWalkFail;
          if ((lVar7 == 0) || (walkExpr(auStack_90), local_6c != 0)) {
            sqlite3ExprCodeRunJustOnce(param_1,lVar7,iVar12 + param_3);
            goto LAB_010a2ddc;
          }
        }
        iVar2 = iVar12 + param_3;
        iVar6 = sqlite3ExprCodeTarget(param_1,lVar7,iVar12 + param_3);
        if (iVar6 != iVar2) {
          if ((param_5 & 1) != 0) {
            pcVar8 = &sqlite3VdbeGetOp_dummy;
            if (*(char *)(*plVar10 + 99) == '\0') {
              pcVar8 = (char *)(plVar10[0x12] + (long)(int)plVar10[0x13] * 0x18 + -0x18);
            }
            if ((((*pcVar8 == 'N') &&
                 (iVar1 = *(int *)(pcVar8 + 0xc) + 1, iVar1 + *(int *)(pcVar8 + 4) == iVar6)) &&
                (iVar1 + *(int *)(pcVar8 + 8) == iVar2)) && (*(short *)(pcVar8 + 2) == 0)) {
              *(int *)(pcVar8 + 0xc) = iVar1;
              goto LAB_010a2ddc;
            }
          }
          iVar1 = (int)plVar10[0x13];
          if (*(int *)((long)plVar10 + 0x9c) <= iVar1) goto LAB_010a2f54;
          puVar9 = (undefined1 *)(plVar10[0x12] + (long)iVar1 * 0x18);
          *(int *)(plVar10 + 0x13) = iVar1 + 1;
          *puVar9 = uVar5;
          *(undefined2 *)(puVar9 + 2) = 0;
          *(int *)(puVar9 + 4) = iVar6;
          *(int *)(puVar9 + 8) = iVar2;
          *(undefined4 *)(puVar9 + 0xc) = 0;
          *(undefined8 *)(puVar9 + 0x10) = 0;
          puVar9[1] = 0;
        }
      }
      else if ((uVar3 >> 3 & 1) == 0) {
        iVar2 = (int)plVar10[0x13];
        iVar6 = param_4 + -1 + (uint)*puVar13;
        if (iVar2 < *(int *)((long)plVar10 + 0x9c)) {
          puVar9 = (undefined1 *)(plVar10[0x12] + (long)iVar2 * 0x18);
          *(int *)(plVar10 + 0x13) = iVar2 + 1;
          *puVar9 = uVar5;
          *(undefined2 *)(puVar9 + 2) = 0;
          *(int *)(puVar9 + 4) = iVar6;
          *(int *)(puVar9 + 8) = iVar12 + param_3;
          *(undefined4 *)(puVar9 + 0xc) = 0;
          *(undefined8 *)(puVar9 + 0x10) = 0;
          puVar9[1] = 0;
        }
        else {
LAB_010a2f54:
          growOp3(plVar10,uVar4,iVar6,iVar12 + param_3,0);
        }
      }
      else {
        iVar12 = iVar12 + -1;
        iVar11 = iVar11 + -1;
      }
LAB_010a2ddc:
      iVar12 = iVar12 + 1;
      puVar13 = puVar13 + 0xc;
    } while (iVar12 < iVar11);
  }
  return;
}

