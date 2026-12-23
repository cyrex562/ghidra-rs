
ulong exprCodeInlineFunction(long param_1,uint *param_2,int param_3,uint param_4)

{
  int iVar1;
  undefined4 uVar2;
  uint uVar3;
  int iVar4;
  uint uVar5;
  undefined8 uVar6;
  undefined1 uVar7;
  undefined8 *puVar8;
  undefined4 *puVar9;
  char *pcVar10;
  undefined1 *puVar11;
  ulong uVar12;
  long *plVar13;
  long lVar14;
  long lVar15;
  uint *puVar16;
  undefined8 local_b0;
  undefined8 uStack_a8;
  undefined8 uStack_a0;
  undefined8 uStack_98;
  uint *local_90;
  undefined8 uStack_88;
  undefined8 uStack_80;
  undefined8 uStack_78;
  undefined8 local_70;
  
  plVar13 = *(long **)(param_1 + 0x10);
  uVar12 = (ulong)param_4;
  if (param_3 < 3) {
    if (param_3 == 0) {
      iVar4 = *(int *)(param_1 + 0x44);
      uVar5 = *param_2;
      *(int *)(param_1 + 0x44) = iVar4 + -1;
      if (plVar13 != (long *)0x0) {
        lVar14 = *(long *)(param_2 + 2);
        uVar3 = sqlite3ExprCodeTarget(param_1,lVar14,uVar12);
        if (uVar3 != param_4) {
          if ((lVar14 == 0) || ((*(byte *)(lVar14 + 6) >> 5 & 1) == 0)) {
            uVar7 = 0x4f;
          }
          else {
            uVar7 = 0x4e;
          }
          lVar14 = *(long *)(param_1 + 0x10);
          iVar1 = *(int *)(lVar14 + 0x98);
          if (iVar1 < *(int *)(lVar14 + 0x9c)) {
            puVar11 = (undefined1 *)(*(long *)(lVar14 + 0x90) + (long)iVar1 * 0x18);
            *(int *)(lVar14 + 0x98) = iVar1 + 1;
            *puVar11 = uVar7;
            *(undefined2 *)(puVar11 + 2) = 0;
            *(uint *)(puVar11 + 4) = uVar3;
            *(uint *)(puVar11 + 8) = param_4;
            *(undefined4 *)(puVar11 + 0xc) = 0;
            *(undefined8 *)(puVar11 + 0x10) = 0;
            puVar11[1] = 0;
          }
          else {
            growOp3(lVar14,uVar7,uVar3,param_4,0);
          }
        }
      }
      if (1 < (int)uVar5) {
        lVar14 = (ulong)uVar5 - 1;
        puVar16 = param_2 + 8;
        do {
          iVar1 = (int)plVar13[0x13];
          if (iVar1 < *(int *)((long)plVar13 + 0x9c)) {
            puVar9 = (undefined4 *)(plVar13[0x12] + (long)iVar1 * 0x18);
            *(int *)(plVar13 + 0x13) = iVar1 + 1;
            *puVar9 = 0x33;
            puVar9[1] = param_4;
            puVar9[2] = iVar4 + -1;
            puVar9[3] = 0;
            *(undefined8 *)(puVar9 + 4) = 0;
          }
          else {
            growOp3(plVar13,0x33,uVar12,iVar4 + -1,0);
          }
          lVar15 = *(long *)puVar16;
          if ((*(long *)(param_1 + 0x10) != 0) &&
             (uVar5 = sqlite3ExprCodeTarget(param_1,lVar15,uVar12), uVar5 != param_4)) {
            if ((lVar15 == 0) || ((*(byte *)(lVar15 + 6) >> 5 & 1) == 0)) {
              uVar7 = 0x4f;
            }
            else {
              uVar7 = 0x4e;
            }
            lVar15 = *(long *)(param_1 + 0x10);
            iVar1 = *(int *)(lVar15 + 0x98);
            if (iVar1 < *(int *)(lVar15 + 0x9c)) {
              puVar11 = (undefined1 *)(*(long *)(lVar15 + 0x90) + (long)iVar1 * 0x18);
              *(int *)(lVar15 + 0x98) = iVar1 + 1;
              *puVar11 = uVar7;
              *(undefined2 *)(puVar11 + 2) = 0;
              *(uint *)(puVar11 + 4) = uVar5;
              *(uint *)(puVar11 + 8) = param_4;
              *(undefined4 *)(puVar11 + 0xc) = 0;
              *(undefined8 *)(puVar11 + 0x10) = 0;
              puVar11[1] = 0;
            }
            else {
              growOp3();
            }
          }
          lVar14 = lVar14 + -1;
          puVar16 = puVar16 + 6;
        } while (lVar14 != 0);
      }
      uVar5 = *(uint *)(plVar13 + 0x13);
      if (*(char *)(*plVar13 + 99) == '\0') {
        pcVar10 = (char *)(plVar13[0x12] + (long)(int)uVar5 * 0x18 + -0x18);
      }
      else {
        pcVar10 = &sqlite3VdbeGetOp_dummy;
      }
      if ((*pcVar10 == 'N') && (0 < (int)uVar5)) {
        *(undefined2 *)(plVar13[0x12] + (ulong)uVar5 * 0x18 + -0x16) = 1;
      }
      lVar14 = plVar13[3];
      if (*(int *)(lVar14 + 0x44) + *(int *)(lVar14 + 0x48) < 0) {
        resizeResolveLabel(lVar14,plVar13);
        return uVar12;
      }
      *(uint *)(*(long *)(lVar14 + 0x50) + (long)-iVar4 * 4) = uVar5;
      return uVar12;
    }
    if (param_3 == 1) {
      if (**(char **)(param_2 + 8) != -0x5a) {
        iVar4 = (int)plVar13[0x13];
        if (*(int *)((long)plVar13 + 0x9c) <= iVar4) {
          uVar6 = 0x49;
          uVar2 = 0;
          goto LAB_010a29c4;
        }
        puVar8 = (undefined8 *)(plVar13[0x12] + (long)iVar4 * 0x18);
        *(int *)(plVar13 + 0x13) = iVar4 + 1;
        *puVar8 = 0x49;
        goto LAB_010a29b0;
      }
      uVar2 = sqlite3ExprImpliesNonNullRow
                        (*(undefined8 *)(param_2 + 2),
                         *(undefined4 *)(*(char **)(param_2 + 8) + 0x2c));
    }
    else {
      if (param_3 != 2) goto LAB_010a2938;
      uVar2 = sqlite3ExprImpliesExpr
                        (param_1,*(undefined8 *)(param_2 + 2),*(undefined8 *)(param_2 + 8),
                         0xffffffff);
    }
  }
  else {
    if (param_3 != 3) {
      if (param_3 == 4) {
        uVar5 = sqlite3ExprAffinity(*(undefined8 *)(param_2 + 2));
        if ((uVar5 & 0xff) < 0x41) {
          pcVar10 = "none";
        }
        else {
          pcVar10 = &DAT_0100ba78 + *(int *)(&DAT_0100ba78 + (ulong)((uVar5 & 0xff) - 0x41) * 4);
        }
        iVar4 = (int)plVar13[0x13];
        if (iVar4 < *(int *)((long)plVar13 + 0x9c)) {
          puVar8 = (undefined8 *)(plVar13[0x12] + (long)iVar4 * 0x18);
          *(int *)(plVar13 + 0x13) = iVar4 + 1;
          *puVar8 = 0x74;
          *(uint *)(puVar8 + 1) = param_4;
          *(undefined4 *)((long)puVar8 + 0xc) = 0;
          puVar8[2] = 0;
        }
        else {
          iVar4 = growOp3(plVar13,0x74,0,uVar12,0);
        }
        if (*(char *)(*plVar13 + 99) != '\0') {
          return uVar12;
        }
        if (iVar4 < 0) {
          iVar4 = (int)plVar13[0x13] + -1;
        }
        vdbeChangeP4Full(plVar13,plVar13[0x12] + (long)iVar4 * 0x18,pcVar10,0);
        return uVar12;
      }
      if (param_3 == 5) {
        local_70 = 0;
        uStack_a8 = 0;
        uStack_98 = 0;
        uStack_a0 = 0;
        uStack_88 = 0;
        uStack_78 = 0;
        uStack_80 = 0;
        local_b0 = 0x9c;
        local_90 = param_2;
        uVar12 = sqlite3ExprCodeTarget(param_1,&local_b0,uVar12);
        return uVar12 & 0xffffffff;
      }
LAB_010a2938:
      uVar12 = sqlite3ExprCodeTarget(param_1,*(undefined8 *)(param_2 + 2),uVar12);
      return uVar12;
    }
    uVar2 = sqlite3ExprCompare(0,*(undefined8 *)(param_2 + 2),*(undefined8 *)(param_2 + 8),
                               0xffffffff);
  }
  iVar4 = (int)plVar13[0x13];
  if (*(int *)((long)plVar13 + 0x9c) <= iVar4) {
    uVar6 = 0x46;
LAB_010a29c4:
    growOp3(plVar13,uVar6,uVar2,uVar12,0);
    return uVar12;
  }
  puVar8 = (undefined8 *)(plVar13[0x12] + (long)iVar4 * 0x18);
  *(int *)(plVar13 + 0x13) = iVar4 + 1;
  *(undefined4 *)puVar8 = 0x46;
  *(undefined4 *)((long)puVar8 + 4) = uVar2;
LAB_010a29b0:
  *(uint *)(puVar8 + 1) = param_4;
  *(undefined4 *)((long)puVar8 + 0xc) = 0;
  puVar8[2] = 0;
  return uVar12;
}

