
void updateVirtualTable(long *param_1,int *param_2,long param_3,long param_4,long param_5,
                       long param_6,undefined8 param_7,int param_8)

{
  int iVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  uint uVar5;
  short sVar6;
  int iVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  int iVar11;
  undefined8 *puVar12;
  long *plVar13;
  int *piVar14;
  undefined1 uVar15;
  long lVar16;
  undefined4 *puVar17;
  ulong uVar18;
  undefined1 *puVar19;
  long *plVar20;
  long *plVar21;
  undefined2 *puVar22;
  long *plVar23;
  int iVar24;
  long lVar25;
  long lVar26;
  long lVar27;
  int iVar28;
  
  plVar21 = (long *)param_1[2];
  lVar26 = *param_1;
  for (plVar23 = *(long **)(param_3 + 0x50); (plVar23 != (long *)0x0 && (*plVar23 != lVar26));
      plVar23 = (long *)plVar23[5]) {
  }
  iVar11 = (int)plVar21[0x13];
  iVar2 = *(int *)((long)plVar21 + 0x9c);
  iVar3 = *(int *)((long)param_1 + 0x34);
  sVar6 = *(short *)(param_3 + 0x36);
  iVar9 = param_2[0x12];
  iVar10 = (int)sVar6;
  *(int *)((long)param_1 + 0x34) = iVar3 + 1;
  if (iVar11 < iVar2) {
    puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar11 + 1;
    *puVar17 = 0x73;
    puVar17[1] = iVar3;
    puVar17[2] = iVar10 + 2;
    puVar17[3] = 0;
    *(undefined8 *)(puVar17 + 4) = 0;
  }
  else {
    iVar11 = growOp3(plVar21,0x73,iVar3,sVar6 + 2,0);
  }
  iVar24 = (int)param_1[7];
  iVar4 = *param_2;
  iVar28 = iVar24 + iVar10 + 2;
  iVar2 = iVar24 + 1;
  *(int *)(param_1 + 7) = iVar28;
  if (1 < iVar4) {
    if (*(char *)(param_3 + 0x30) < '\0') {
      plVar13 = (long *)(param_3 + 0x10);
      do {
        lVar27 = *plVar13;
        plVar13 = (long *)(lVar27 + 0x28);
      } while ((*(ushort *)(lVar27 + 99) & 3) != 2);
      sVar6 = **(short **)(lVar27 + 8);
      uVar5 = *(uint *)(param_6 + (long)sVar6 * 4);
      if ((int)uVar5 < 0) {
        puVar12 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
        if (puVar12 != (undefined8 *)0x0) {
          puVar12[8] = 0;
          puVar12[1] = 0;
          *puVar12 = 0;
          puVar12[3] = 0;
          puVar12[2] = 0;
          *(undefined1 *)puVar12 = 0x4b;
          puVar12[5] = 0;
          puVar12[4] = 0;
          puVar12[7] = 0;
          puVar12[6] = 0;
          *(undefined2 *)((long)puVar12 + 0x32) = 0xffff;
          exprSetHeight(puVar12);
          if (*(int *)(*param_1 + 0x94) < *(int *)(puVar12 + 5)) {
            sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
          }
          *(short *)(puVar12 + 6) = sVar6 + 1;
        }
      }
      else {
        lVar25 = *(long *)(param_4 + (ulong)uVar5 * 0x18 + 8);
        if (lVar25 == 0) {
          puVar12 = (undefined8 *)0x0;
        }
        else {
          puVar12 = (undefined8 *)exprDup(lVar26,lVar25,0,0);
        }
      }
    }
    else {
      if (param_5 == 0) {
        puVar12 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
        if (puVar12 != (undefined8 *)0x0) {
          puVar12[8] = 0;
          puVar12[1] = 0;
          *puVar12 = 0;
          puVar12[3] = 0;
          puVar12[2] = 0;
          *(undefined1 *)puVar12 = 0x4b;
          puVar12[5] = 0;
          puVar12[4] = 0;
          puVar12[7] = 0;
          puVar12[6] = 0;
          *(undefined2 *)((long)puVar12 + 0x32) = 0xffff;
          exprSetHeight(puVar12);
          if (*(int *)(*param_1 + 0x94) < *(int *)(puVar12 + 5)) {
            sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
          }
        }
      }
      else {
        puVar12 = (undefined8 *)exprDup(lVar26,param_5,0,0);
      }
      lVar27 = 0;
    }
    piVar14 = (int *)sqlite3ExprListAppendNew(*param_1,puVar12);
    if (0 < *(short *)(param_3 + 0x36)) {
      lVar25 = 0;
      do {
        uVar5 = *(uint *)(param_6 + lVar25 * 4);
        if ((int)uVar5 < 0) {
          puVar12 = (undefined8 *)sqlite3DbMallocRawNN(*param_1,0x48);
          if (puVar12 != (undefined8 *)0x0) {
            puVar12[8] = 0;
            puVar12[1] = 0;
            *puVar12 = 0;
            puVar12[3] = 0;
            puVar12[2] = 0;
            *(undefined1 *)puVar12 = 0x4b;
            puVar12[5] = 0;
            puVar12[4] = 0;
            puVar12[7] = 0;
            puVar12[6] = 0;
            *(undefined2 *)((long)puVar12 + 0x32) = 0xffff;
            exprSetHeight(puVar12);
            if (*(int *)(*param_1 + 0x94) < *(int *)(puVar12 + 5)) {
              sqlite3ErrorMsg(param_1,"Expression tree is too large (maximum depth %d)");
            }
            *(short *)(puVar12 + 6) = (short)lVar25 + 1;
          }
          if (piVar14 == (int *)0x0) {
            lVar16 = *param_1;
            goto LAB_010ddf88;
          }
          iVar11 = *piVar14;
          if (piVar14[1] <= iVar11) {
            lVar16 = *param_1;
            goto LAB_010ddfa4;
          }
          *piVar14 = iVar11 + 1;
          *(undefined8 **)(piVar14 + (long)iVar11 * 6 + 2) = puVar12;
          (piVar14 + (long)iVar11 * 6 + 4)[0] = 0;
          (piVar14 + (long)iVar11 * 6 + 4)[1] = 0;
          (piVar14 + (long)iVar11 * 6 + 6)[0] = 0;
          (piVar14 + (long)iVar11 * 6 + 6)[1] = 0;
        }
        else {
          lVar16 = *(long *)(param_4 + 8 + (ulong)uVar5 * 0x18);
          if (lVar16 == 0) {
            puVar12 = (undefined8 *)0x0;
          }
          else {
            puVar12 = (undefined8 *)exprDup(lVar26,lVar16,0,0);
          }
          if (piVar14 == (int *)0x0) {
            lVar16 = *param_1;
LAB_010ddf88:
            piVar14 = (int *)sqlite3ExprListAppendNew(lVar16,puVar12);
          }
          else {
            iVar11 = *piVar14;
            if (iVar11 < piVar14[1]) {
              *piVar14 = iVar11 + 1;
              (piVar14 + (long)iVar11 * 6 + 4)[0] = 0;
              (piVar14 + (long)iVar11 * 6 + 4)[1] = 0;
              (piVar14 + (long)iVar11 * 6 + 6)[0] = 0;
              (piVar14 + (long)iVar11 * 6 + 6)[1] = 0;
              *(undefined8 **)(piVar14 + (long)iVar11 * 6 + 2) = puVar12;
            }
            else {
              lVar16 = *param_1;
LAB_010ddfa4:
              piVar14 = (int *)sqlite3ExprListAppendGrow(lVar16,piVar14,puVar12);
            }
          }
        }
        lVar25 = lVar25 + 1;
      } while (lVar25 < *(short *)(param_3 + 0x36));
    }
    updateFromSelect(param_1,iVar3,lVar27,piVar14,param_2,param_7);
    if (piVar14 != (int *)0x0) {
      exprListDeleteNN(lVar26,piVar14);
    }
    lVar26 = 0;
    goto LAB_010ddff0;
  }
  *(int *)(param_1 + 7) = iVar28 + 2;
  lVar26 = sqlite3WhereBegin(param_1,param_2,param_7,0,0,4,0);
  if (lVar26 == 0) {
    return;
  }
  iVar4 = iVar28 + 2;
  if (0 < *(short *)(param_3 + 0x36)) {
    uVar18 = 0;
    iVar8 = iVar24 + 3;
    do {
      uVar5 = *(uint *)(param_6 + uVar18 * 4);
      if ((int)uVar5 < 0) {
        iVar7 = (int)plVar21[0x13];
        if (iVar7 < *(int *)((long)plVar21 + 0x9c)) {
          puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar7 * 0x18);
          *(int *)(plVar21 + 0x13) = iVar7 + 1;
          *puVar17 = 0xac;
          puVar17[1] = iVar9;
          puVar17[2] = (int)uVar18;
          puVar17[3] = iVar8;
          *(undefined8 *)(puVar17 + 4) = 0;
        }
        else {
          growOp3(plVar21,0xac,iVar9,uVar18 & 0xffffffff,iVar8);
        }
        if (0 < (int)*(uint *)(plVar21 + 0x13)) {
          *(undefined2 *)(plVar21[0x12] + (ulong)*(uint *)(plVar21 + 0x13) * 0x18 + -0x16) = 1;
        }
      }
      else if (param_1[2] != 0) {
        lVar27 = *(long *)(param_4 + 8 + (ulong)uVar5 * 0x18);
        iVar7 = sqlite3ExprCodeTarget(param_1,lVar27,iVar8);
        if (iVar8 != iVar7) {
          if ((lVar27 == 0) || ((*(byte *)(lVar27 + 6) >> 5 & 1) == 0)) {
            uVar15 = 0x4f;
          }
          else {
            uVar15 = 0x4e;
          }
          lVar27 = param_1[2];
          iVar1 = *(int *)(lVar27 + 0x98);
          if (iVar1 < *(int *)(lVar27 + 0x9c)) {
            puVar19 = (undefined1 *)(*(long *)(lVar27 + 0x90) + (long)iVar1 * 0x18);
            *(int *)(lVar27 + 0x98) = iVar1 + 1;
            *puVar19 = uVar15;
            *(undefined2 *)(puVar19 + 2) = 0;
            *(int *)(puVar19 + 4) = iVar7;
            *(int *)(puVar19 + 8) = iVar8;
            *(undefined4 *)(puVar19 + 0xc) = 0;
            *(undefined8 *)(puVar19 + 0x10) = 0;
            puVar19[1] = 0;
          }
          else {
            growOp3();
          }
        }
      }
      uVar18 = uVar18 + 1;
      iVar8 = iVar8 + 1;
    } while ((long)uVar18 < (long)*(short *)(param_3 + 0x36));
  }
  if (*(char *)(param_3 + 0x30) < '\0') {
    plVar13 = (long *)(param_3 + 0x10);
    do {
      lVar27 = *plVar13;
      plVar13 = (long *)(lVar27 + 0x28);
    } while ((*(ushort *)(lVar27 + 99) & 3) != 2);
    iVar8 = (int)plVar21[0x13];
    sVar6 = **(short **)(lVar27 + 8);
    if (iVar8 < *(int *)((long)plVar21 + 0x9c)) {
      puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar21 + 0x13) = iVar8 + 1;
      *puVar17 = 0xac;
      puVar17[1] = iVar9;
      puVar17[2] = (int)sVar6;
      puVar17[3] = iVar24 + 1;
      *(undefined8 *)(puVar17 + 4) = 0;
    }
    else {
      growOp3(plVar21,0xac,iVar9,(int)sVar6,iVar24 + 1);
    }
    iVar7 = (int)plVar21[0x13];
    iVar8 = iVar24 + sVar6 + 3;
    if (iVar7 < *(int *)((long)plVar21 + 0x9c)) {
      puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar21 + 0x13) = iVar7 + 1;
      *puVar17 = 0x4f;
      puVar17[1] = iVar8;
      puVar17[2] = iVar24 + 2;
      puVar17[3] = 0;
      *(undefined8 *)(puVar17 + 4) = 0;
    }
    else {
      growOp3(plVar21,0x4f,iVar8,iVar24 + 2,0);
    }
  }
  else {
    iVar8 = (int)plVar21[0x13];
    if (iVar8 < *(int *)((long)plVar21 + 0x9c)) {
      puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar8 * 0x18);
      *(int *)(plVar21 + 0x13) = iVar8 + 1;
      *puVar17 = 0x85;
      puVar17[1] = iVar9;
      puVar17[2] = iVar24 + 1;
      puVar17[3] = 0;
      *(undefined8 *)(puVar17 + 4) = 0;
    }
    else {
      growOp3(plVar21,0x85,iVar9,iVar24 + 1,0);
    }
    iVar24 = iVar24 + 2;
    if (param_5 == 0) {
      iVar8 = (int)plVar21[0x13];
      if (iVar8 < *(int *)((long)plVar21 + 0x9c)) {
        puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar8 * 0x18);
        *(int *)(plVar21 + 0x13) = iVar8 + 1;
        *puVar17 = 0x85;
        puVar17[1] = iVar9;
        puVar17[2] = iVar24;
        puVar17[3] = 0;
        *(undefined8 *)(puVar17 + 4) = 0;
      }
      else {
        uVar15 = 0x85;
        plVar13 = plVar21;
        iVar8 = iVar9;
LAB_010de3d8:
        growOp3(plVar13,uVar15,iVar8,iVar24,0);
      }
    }
    else if ((param_1[2] != 0) &&
            (iVar8 = sqlite3ExprCodeTarget(param_1,param_5,iVar24), iVar8 != iVar24)) {
      plVar13 = (long *)param_1[2];
      iVar7 = (int)plVar13[0x13];
      uVar15 = 0x4e;
      if ((*(byte *)(param_5 + 6) & 0x20) == 0) {
        uVar15 = 0x4f;
      }
      if (*(int *)((long)plVar13 + 0x9c) <= iVar7) goto LAB_010de3d8;
      puVar19 = (undefined1 *)(plVar13[0x12] + (long)iVar7 * 0x18);
      *(int *)(plVar13 + 0x13) = iVar7 + 1;
      *puVar19 = uVar15;
      *(undefined2 *)(puVar19 + 2) = 0;
      *(int *)(puVar19 + 4) = iVar8;
      *(int *)(puVar19 + 8) = iVar24;
      *(undefined4 *)(puVar19 + 0xc) = 0;
      *(undefined8 *)(puVar19 + 0x10) = 0;
      puVar19[1] = 0;
    }
  }
  iVar24 = iVar10 + 2;
  if (*(char *)(lVar26 + 0x42) != '\0') {
    if (*(char *)(*plVar21 + 99) == '\0') {
      puVar22 = (undefined2 *)(plVar21[0x12] + (long)iVar11 * 0x18);
      freeP4(*plVar21,(long)*(char *)((long)puVar22 + 1),*(undefined8 *)(puVar22 + 8));
      *(undefined8 *)(puVar22 + 8) = 0;
      *puVar22 = 0xb3;
    }
    iVar11 = (int)plVar21[0x13];
    if (iVar11 < *(int *)((long)plVar21 + 0x9c)) {
      puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar21 + 0x13) = iVar11 + 1;
      *puVar17 = 0x78;
      puVar17[1] = iVar9;
      *(undefined8 *)(puVar17 + 2) = 0;
      *(undefined8 *)(puVar17 + 4) = 0;
    }
    else {
      growOp3(plVar21,0x78,iVar9,0,0);
    }
    plVar13 = param_1;
    if ((long *)param_1[0x14] != (long *)0x0) {
      plVar13 = (long *)param_1[0x14];
    }
    uVar5 = *(uint *)(plVar13 + 0x22);
    uVar18 = (ulong)uVar5;
    if (0 < (int)uVar5) {
      plVar20 = (long *)plVar13[0x2d];
      do {
        if (param_3 == *plVar20) goto LAB_010de638;
        uVar18 = uVar18 - 1;
        plVar20 = plVar20 + 1;
      } while (uVar18 != 0);
    }
    lVar27 = sqlite3Realloc((long *)plVar13[0x2d],(long)(int)(uVar5 * 8 + 8));
    if (lVar27 == 0) {
      lVar27 = *plVar13;
      if ((*(char *)(lVar27 + 99) == '\0') && (*(char *)(lVar27 + 100) == '\0')) {
        *(undefined1 *)(lVar27 + 99) = 1;
        if (0 < *(int *)(lVar27 + 0xdc)) {
          *(undefined4 *)(lVar27 + 400) = 1;
        }
        *(undefined2 *)(lVar27 + 0x19c) = 0;
        *(int *)(lVar27 + 0x198) = *(int *)(lVar27 + 0x198) + 1;
        if (*(long *)(lVar27 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(lVar27 + 0x158) + 0x18) = 7;
        }
      }
    }
    else {
      lVar25 = plVar13[0x22];
      plVar13[0x2d] = lVar27;
      *(long *)(lVar27 + (long)(int)lVar25 * 8) = param_3;
      *(int *)(plVar13 + 0x22) = (int)lVar25 + 1;
    }
LAB_010de638:
    iVar11 = (int)plVar21[0x13];
    if (iVar11 < *(int *)((long)plVar21 + 0x9c)) {
      puVar12 = (undefined8 *)(plVar21[0x12] + (long)iVar11 * 0x18);
      *(int *)(plVar21 + 0x13) = iVar11 + 1;
      *puVar12 = 10;
      *(int *)(puVar12 + 1) = iVar24;
      *(int *)((long)puVar12 + 0xc) = iVar2;
      puVar12[2] = 0;
    }
    else {
      iVar11 = growOp3(plVar21,10,0,iVar24,iVar2);
    }
    if (*(char *)(*plVar21 + 99) == '\0') {
      if (iVar11 < 0) {
        iVar11 = (int)plVar21[0x13] + -1;
      }
      lVar27 = plVar21[0x12] + (long)iVar11 * 0x18;
      if (*(char *)(lVar27 + 1) == '\0') {
        if (plVar23 != (long *)0x0) {
          *(long **)(lVar27 + 0x10) = plVar23;
          lVar25 = plVar23[3];
          *(undefined1 *)(lVar27 + 1) = 0xf4;
          *(int *)(plVar23 + 3) = (int)lVar25 + 1;
        }
      }
      else {
        vdbeChangeP4Full(plVar21,lVar27,plVar23,0xfffffff4);
      }
    }
    if (0 < (int)*(uint *)(plVar21 + 0x13)) {
      iVar11 = 2;
      if (param_8 != 0xb) {
        iVar11 = param_8;
      }
      *(short *)(plVar21[0x12] + (ulong)*(uint *)(plVar21 + 0x13) * 0x18 + -0x16) = (short)iVar11;
    }
    if ((long *)param_1[0x14] != (long *)0x0) {
      param_1 = (long *)param_1[0x14];
    }
    *(undefined1 *)((long)param_1 + 0x21) = 1;
    sqlite3WhereEnd(lVar26);
    return;
  }
  iVar11 = (int)plVar21[0x13];
  iVar9 = *(int *)((long)plVar21 + 0x9c);
  plVar13 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar13 = (long *)param_1[0x14];
  }
  *(undefined1 *)(plVar13 + 4) = 1;
  iVar28 = iVar28 + 1;
  if (iVar11 < iVar9) {
    puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar11 + 1;
    *puVar17 = 0x5f;
    puVar17[1] = iVar2;
    puVar17[2] = iVar24;
    puVar17[3] = iVar28;
    *(undefined8 *)(puVar17 + 4) = 0;
  }
  else {
    growOp3(plVar21,0x5f,iVar2,iVar10 + 2,iVar28);
  }
  iVar11 = (int)plVar21[0x13];
  if (iVar11 < *(int *)((long)plVar21 + 0x9c)) {
    puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar11 + 1;
    *puVar17 = 0x7d;
    puVar17[1] = iVar3;
    puVar17[2] = iVar4;
    puVar17[3] = 0;
    *(undefined8 *)(puVar17 + 4) = 0;
  }
  else {
    growOp3(plVar21,0x7d,iVar3,iVar4,0);
  }
  iVar11 = (int)plVar21[0x13];
  if (iVar11 < *(int *)((long)plVar21 + 0x9c)) {
    puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar11 + 1;
    *puVar17 = 0x7e;
    puVar17[1] = iVar3;
    puVar17[2] = iVar28;
    puVar17[3] = iVar4;
    *(undefined8 *)(puVar17 + 4) = 0;
  }
  else {
    growOp3(plVar21,0x7e,iVar3,iVar28,iVar4);
  }
LAB_010ddff0:
  if (*param_2 == 1) {
    sqlite3WhereEnd(lVar26);
  }
  iVar9 = (int)plVar21[0x13];
  iVar11 = iVar10 + 2;
  if (iVar9 < *(int *)((long)plVar21 + 0x9c)) {
    puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar9 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar9 + 1;
    *puVar17 = 0x26;
    puVar17[1] = iVar3;
    *(undefined8 *)(puVar17 + 2) = 0;
    *(undefined8 *)(puVar17 + 4) = 0;
  }
  else {
    iVar9 = growOp3(plVar21,0x26,iVar3,0,0);
  }
  if (-2 < iVar10) {
    iVar10 = 0;
    iVar24 = iVar2;
    iVar28 = iVar11;
    do {
      iVar4 = (int)plVar21[0x13];
      if (iVar4 < *(int *)((long)plVar21 + 0x9c)) {
        puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar4 * 0x18);
        *(int *)(plVar21 + 0x13) = iVar4 + 1;
        *puVar17 = 0x5c;
        puVar17[1] = iVar3;
        puVar17[2] = iVar10;
        puVar17[3] = iVar24;
        *(undefined8 *)(puVar17 + 4) = 0;
      }
      else {
        growOp3(plVar21,0x5c,iVar3,iVar10,iVar24);
      }
      iVar28 = iVar28 + -1;
      iVar10 = iVar10 + 1;
      iVar24 = iVar24 + 1;
    } while (iVar28 != 0);
  }
  plVar13 = param_1;
  if ((long *)param_1[0x14] != (long *)0x0) {
    plVar13 = (long *)param_1[0x14];
  }
  uVar5 = *(uint *)(plVar13 + 0x22);
  uVar18 = (ulong)uVar5;
  if (0 < (int)uVar5) {
    plVar20 = (long *)plVar13[0x2d];
    do {
      if (param_3 == *plVar20) goto LAB_010de190;
      uVar18 = uVar18 - 1;
      plVar20 = plVar20 + 1;
    } while (uVar18 != 0);
  }
  lVar26 = sqlite3Realloc((long *)plVar13[0x2d],(long)(int)(uVar5 * 8 + 8));
  if (lVar26 == 0) {
    lVar26 = *plVar13;
    if ((*(char *)(lVar26 + 99) == '\0') && (*(char *)(lVar26 + 100) == '\0')) {
      *(undefined1 *)(lVar26 + 99) = 1;
      if (0 < *(int *)(lVar26 + 0xdc)) {
        *(undefined4 *)(lVar26 + 400) = 1;
      }
      *(undefined2 *)(lVar26 + 0x19c) = 0;
      *(int *)(lVar26 + 0x198) = *(int *)(lVar26 + 0x198) + 1;
      if (*(long *)(lVar26 + 0x158) != 0) {
        *(undefined4 *)(*(long *)(lVar26 + 0x158) + 0x18) = 7;
      }
    }
  }
  else {
    lVar27 = plVar13[0x22];
    plVar13[0x2d] = lVar26;
    *(long *)(lVar26 + (long)(int)lVar27 * 8) = param_3;
    *(int *)(plVar13 + 0x22) = (int)lVar27 + 1;
  }
LAB_010de190:
  iVar10 = (int)plVar21[0x13];
  if (iVar10 < *(int *)((long)plVar21 + 0x9c)) {
    puVar12 = (undefined8 *)(plVar21[0x12] + (long)iVar10 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar10 + 1;
    *puVar12 = 10;
    *(int *)(puVar12 + 1) = iVar11;
    *(int *)((long)puVar12 + 0xc) = iVar2;
    puVar12[2] = 0;
  }
  else {
    iVar10 = growOp3(plVar21,10,0,iVar11,iVar2);
  }
  if (*(char *)(*plVar21 + 99) == '\0') {
    if (iVar10 < 0) {
      iVar10 = (int)plVar21[0x13] + -1;
    }
    lVar26 = plVar21[0x12] + (long)iVar10 * 0x18;
    if (*(char *)(lVar26 + 1) == '\0') {
      if (plVar23 != (long *)0x0) {
        *(long **)(lVar26 + 0x10) = plVar23;
        lVar27 = plVar23[3];
        *(undefined1 *)(lVar26 + 1) = 0xf4;
        *(int *)(plVar23 + 3) = (int)lVar27 + 1;
      }
    }
    else {
      vdbeChangeP4Full(plVar21,lVar26,plVar23,0xfffffff4);
    }
  }
  uVar5 = *(uint *)(plVar21 + 0x13);
  if (0 < (int)uVar5) {
    iVar11 = 2;
    if (param_8 != 0xb) {
      iVar11 = param_8;
    }
    *(short *)(plVar21[0x12] + (ulong)uVar5 * 0x18 + -0x16) = (short)iVar11;
  }
  iVar11 = *(int *)((long)plVar21 + 0x9c);
  if ((long *)param_1[0x14] != (long *)0x0) {
    param_1 = (long *)param_1[0x14];
  }
  *(undefined1 *)((long)param_1 + 0x21) = 1;
  if ((int)uVar5 < iVar11) {
    puVar17 = (undefined4 *)(plVar21[0x12] + (long)(int)uVar5 * 0x18);
    *(uint *)(plVar21 + 0x13) = uVar5 + 1;
    *puVar17 = 5;
    puVar17[1] = iVar3;
    puVar17[2] = iVar9 + 1;
    puVar17[3] = 0;
    *(undefined8 *)(puVar17 + 4) = 0;
  }
  else {
    growOp3(plVar21,5,iVar3,iVar9 + 1,0);
  }
  iVar11 = (int)plVar21[0x13];
  if (*(char *)(*plVar21 + 99) == '\0') {
    iVar2 = iVar11 + -1;
    if (-1 < iVar9) {
      iVar2 = iVar9;
    }
    puVar19 = (undefined1 *)(plVar21[0x12] + (long)iVar2 * 0x18);
  }
  else {
    puVar19 = &sqlite3VdbeGetOp_dummy;
  }
  iVar2 = *(int *)((long)plVar21 + 0x9c);
  *(int *)(puVar19 + 8) = iVar11;
  if (iVar11 < iVar2) {
    puVar17 = (undefined4 *)(plVar21[0x12] + (long)iVar11 * 0x18);
    *(int *)(plVar21 + 0x13) = iVar11 + 1;
    *puVar17 = 0x78;
    puVar17[1] = iVar3;
    *(undefined8 *)(puVar17 + 2) = 0;
    *(undefined8 *)(puVar17 + 4) = 0;
    return;
  }
  growOp3(plVar21,0x78,iVar3,0,0);
  return;
}

