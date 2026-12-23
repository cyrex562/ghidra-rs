
void sqlite3FinishCoding(long *param_1)

{
  int iVar1;
  undefined4 uVar2;
  uint uVar3;
  long lVar4;
  int iVar5;
  int iVar6;
  int iVar7;
  undefined1 uVar8;
  undefined4 uVar9;
  undefined4 *puVar10;
  long lVar11;
  undefined1 *puVar12;
  long *plVar13;
  uint uVar14;
  ulong uVar15;
  long *plVar16;
  int *piVar17;
  long lVar18;
  long lVar19;
  int *piVar20;
  
  if (*(char *)((long)param_1 + 0x1e) != '\0') {
    return;
  }
  lVar18 = *param_1;
  if ((*(char *)(lVar18 + 99) == '\0') && ((int)param_1[6] == 0)) {
    plVar13 = (long *)param_1[2];
    if (plVar13 == (long *)0x0) {
      if (*(char *)(lVar18 + 0xc5) != '\0') {
        uVar9 = 0x65;
        goto LAB_01086ce4;
      }
      plVar13 = (long *)sqlite3GetVdbe(param_1);
      if (plVar13 == (long *)0x0) goto LAB_01086ce0;
    }
    if ((*(char *)((long)param_1 + 0xc5) != '\0') &&
       (lVar19 = param_1[0x16], *(int *)(lVar19 + 0xbc) != 0)) {
      iVar5 = sqlite3VdbeAddOp1(plVar13,0x26,*(undefined4 *)(lVar19 + 0xb8));
      iVar7 = *(int *)(lVar19 + 0xc0);
      iVar6 = 0;
      if (0 < *(int *)(lVar19 + 0xbc)) {
        do {
          iVar1 = (int)plVar13[0x13];
          uVar9 = *(undefined4 *)(lVar19 + 0xb8);
          if (iVar1 < *(int *)((long)plVar13 + 0x9c)) {
            puVar10 = (undefined4 *)(plVar13[0x12] + (long)iVar1 * 0x18);
            *(int *)(plVar13 + 0x13) = iVar1 + 1;
            *puVar10 = 0x5c;
            puVar10[1] = uVar9;
            puVar10[2] = iVar6;
            puVar10[3] = iVar7 + iVar6;
            *(undefined8 *)(puVar10 + 4) = 0;
          }
          else {
            growOp3(plVar13,0x5c,uVar9,iVar6,iVar7 + iVar6);
          }
          iVar6 = iVar6 + 1;
        } while (iVar6 < *(int *)(lVar19 + 0xbc));
      }
      sqlite3VdbeAddOp2(plVar13,0x52,iVar7,iVar6);
      sqlite3VdbeAddOp2(plVar13,5,*(undefined4 *)(lVar19 + 0xb8),iVar5 + 1);
      if (*(char *)(*plVar13 + 99) == '\0') {
        iVar6 = (int)plVar13[0x13] + -1;
        if (-1 < iVar5) {
          iVar6 = iVar5;
        }
        puVar12 = (undefined1 *)(plVar13[0x12] + (long)iVar6 * 0x18);
      }
      else {
        puVar12 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar12 + 8) = (int)plVar13[0x13];
    }
    iVar6 = (int)plVar13[0x13];
    if (iVar6 < *(int *)((long)plVar13 + 0x9c)) {
      puVar12 = (undefined1 *)(plVar13[0x12] + (long)iVar6 * 0x18);
      *(int *)(plVar13 + 0x13) = iVar6 + 1;
      *puVar12 = 0x45;
      *(undefined8 *)(puVar12 + 9) = 0;
      *(undefined8 *)(puVar12 + 1) = 0;
      *(undefined8 *)(puVar12 + 0x10) = 0;
    }
    else {
      growOp3(plVar13,0x45,0,0,0);
    }
    if ((*(char *)(lVar18 + 99) == '\0') &&
       ((*(int *)((long)param_1 + 0x74) != 0 || (param_1[0xb] != 0)))) {
      if (*(char *)(*plVar13 + 99) == '\0') {
        puVar12 = (undefined1 *)plVar13[0x12];
      }
      else {
        puVar12 = &sqlite3VdbeGetOp_dummy;
      }
      iVar6 = *(int *)(lVar18 + 0x28);
      *(int *)(puVar12 + 8) = (int)plVar13[0x13];
      if (0 < iVar6) {
        lVar19 = 0;
        uVar15 = 0;
        do {
          uVar14 = (uint)uVar15;
          uVar3 = 1 << (ulong)(uVar14 & 0x1f);
          if ((*(uint *)((long)param_1 + 0x74) & uVar3) != 0) {
            *(uint *)(plVar13 + 0x1a) = *(uint *)(plVar13 + 0x1a) | uVar3;
            if ((uVar15 != 1) &&
               (*(char *)(*(long *)(*(long *)(*plVar13 + 0x20) + lVar19 + 8) + 0x11) != '\0')) {
              *(uint *)((long)plVar13 + 0xd4) = *(uint *)((long)plVar13 + 0xd4) | uVar3;
            }
            uVar3 = *(uint *)(param_1 + 0xe);
            iVar6 = (int)plVar13[0x13];
            puVar10 = *(undefined4 **)(*(long *)(lVar18 + 0x20) + lVar19 + 0x18);
            uVar9 = *puVar10;
            uVar2 = puVar10[1];
            if (iVar6 < *(int *)((long)plVar13 + 0x9c)) {
              puVar10 = (undefined4 *)(plVar13[0x12] + (long)iVar6 * 0x18);
              *(int *)(plVar13 + 0x13) = iVar6 + 1;
              *puVar10 = 2;
              puVar10[1] = uVar14;
              puVar10[2] = uVar3 >> (ulong)(uVar14 & 0x1f) & 1;
              puVar10[3] = uVar9;
              *(undefined8 *)(puVar10 + 4) = 0;
            }
            else {
              iVar6 = growOp3(plVar13,2,uVar15 & 0xffffffff);
            }
            if (*(char *)(*plVar13 + 99) == '\0') {
              lVar11 = plVar13[0x12] + (long)iVar6 * 0x18;
              *(undefined1 *)(lVar11 + 1) = 0xfd;
              *(undefined4 *)(lVar11 + 0x10) = uVar2;
            }
            if ((*(char *)(lVar18 + 0xc5) == '\0') && (0 < (int)*(uint *)(plVar13 + 0x13))) {
              *(undefined2 *)(plVar13[0x12] + (ulong)*(uint *)(plVar13 + 0x13) * 0x18 + -0x16) = 1;
            }
          }
          uVar15 = uVar15 + 1;
          lVar19 = lVar19 + 0x20;
        } while ((long)uVar15 < (long)*(int *)(lVar18 + 0x28));
      }
      if (0 < (int)param_1[0x22]) {
        lVar19 = 0;
        do {
          for (plVar16 = *(long **)(*(long *)(param_1[0x2d] + lVar19 * 8) + 0x50);
              (plVar16 != (long *)0x0 && (*plVar16 != lVar18)); plVar16 = (long *)plVar16[5]) {
          }
          iVar6 = (int)plVar13[0x13];
          if (iVar6 < *(int *)((long)plVar13 + 0x9c)) {
            puVar12 = (undefined1 *)(plVar13[0x12] + (long)iVar6 * 0x18);
            *(int *)(plVar13 + 0x13) = iVar6 + 1;
            *puVar12 = 0xa8;
            *(undefined8 *)(puVar12 + 9) = 0;
            *(undefined8 *)(puVar12 + 1) = 0;
            *(undefined8 *)(puVar12 + 0x10) = 0;
          }
          else {
            iVar6 = growOp3(plVar13,0xa8,0,0,0);
          }
          if (*(char *)(*plVar13 + 99) == '\0') {
            if (iVar6 < 0) {
              iVar6 = (int)plVar13[0x13] + -1;
            }
            lVar11 = plVar13[0x12] + (long)iVar6 * 0x18;
            if (*(char *)(lVar11 + 1) == '\0') {
              if (plVar16 != (long *)0x0) {
                *(long **)(lVar11 + 0x10) = plVar16;
                lVar4 = plVar16[3];
                *(undefined1 *)(lVar11 + 1) = 0xf4;
                *(int *)(plVar16 + 3) = (int)lVar4 + 1;
              }
            }
            else {
              vdbeChangeP4Full(plVar13,lVar11,plVar16,0xfffffff4);
            }
          }
          lVar19 = lVar19 + 1;
        } while (lVar19 < (int)param_1[0x22]);
      }
      *(undefined4 *)(param_1 + 0x22) = 0;
      codeTableLocks(param_1);
      sqlite3AutoincrementBegin(param_1);
      piVar17 = (int *)param_1[0xb];
      if ((piVar17 != (int *)0x0) &&
         (iVar6 = *piVar17, *(undefined1 *)((long)param_1 + 0x23) = 0, 0 < iVar6)) {
        lVar19 = 0;
        piVar20 = piVar17 + 7;
        do {
          iVar6 = *piVar20;
          if ((0 < iVar6) && (param_1[2] != 0)) {
            lVar11 = *(long *)(piVar20 + -5);
            iVar7 = sqlite3ExprCodeTarget(param_1,lVar11,iVar6);
            if (iVar7 != iVar6) {
              if ((lVar11 == 0) || ((*(byte *)(lVar11 + 6) >> 5 & 1) == 0)) {
                uVar8 = 0x4f;
              }
              else {
                uVar8 = 0x4e;
              }
              lVar11 = param_1[2];
              iVar5 = *(int *)(lVar11 + 0x98);
              if (iVar5 < *(int *)(lVar11 + 0x9c)) {
                puVar12 = (undefined1 *)(*(long *)(lVar11 + 0x90) + (long)iVar5 * 0x18);
                *(int *)(lVar11 + 0x98) = iVar5 + 1;
                *puVar12 = uVar8;
                *(undefined2 *)(puVar12 + 2) = 0;
                *(int *)(puVar12 + 4) = iVar7;
                *(int *)(puVar12 + 8) = iVar6;
                *(undefined4 *)(puVar12 + 0xc) = 0;
                *(undefined8 *)(puVar12 + 0x10) = 0;
                puVar12[1] = 0;
              }
              else {
                growOp3();
              }
            }
          }
          lVar19 = lVar19 + 1;
          piVar20 = piVar20 + 6;
        } while (lVar19 < *piVar17);
      }
      if ((*(char *)((long)param_1 + 0xc5) != '\0') && (*(int *)(param_1[0x16] + 0xbc) != 0)) {
        sqlite3VdbeAddOp2(plVar13,0x73,*(undefined4 *)(param_1[0x16] + 0xb8));
      }
      sqlite3VdbeGoto(plVar13,1);
    }
    if (((int)param_1[6] == 0) && (*(char *)(lVar18 + 99) == '\0')) {
      sqlite3VdbeMakeReady(plVar13,param_1);
      uVar9 = 0x65;
      goto LAB_01086ce4;
    }
  }
  else if ((int)param_1[3] != 0) {
    return;
  }
LAB_01086ce0:
  uVar9 = 1;
LAB_01086ce4:
  *(undefined4 *)(param_1 + 3) = uVar9;
  return;
}

