
void sqlite3FinishCoding(long *param_1)

{
  undefined8 *puVar1;
  byte bVar2;
  undefined4 uVar3;
  int iVar4;
  long lVar5;
  undefined4 *puVar6;
  undefined8 uVar7;
  int *piVar8;
  uint uVar9;
  int iVar10;
  long lVar11;
  undefined1 *puVar12;
  long lVar13;
  long lVar14;
  long *plVar15;
  uint uVar16;
  int iVar17;
  long *plVar18;
  int iVar19;
  int iVar20;
  ulong uVar21;
  int *piVar22;
  long lVar23;
  undefined8 uVar24;
  int local_48;
  int local_44;
  
  if (*(char *)((long)param_1 + 0x1e) != '\0') {
    return;
  }
  lVar5 = *param_1;
  if ((*(char *)(lVar5 + 99) == '\0') && ((int)param_1[6] == 0)) {
    plVar15 = (long *)param_1[2];
    if (plVar15 == (long *)0x0) {
      if (*(char *)(lVar5 + 0xc5) == '\0') {
        if ((param_1[0x14] == 0) && ((*(byte *)(lVar5 + 0x5c) & 8) == 0)) {
          *(undefined1 *)((long)param_1 + 0x23) = 1;
        }
        plVar15 = (long *)sqlite3VdbeCreate(param_1);
        if (plVar15 == (long *)0x0) goto LAB_00477049;
        goto LAB_00476d53;
      }
    }
    else {
LAB_00476d53:
      iVar10 = (int)plVar15[0x13];
      lVar11 = (long)iVar10;
      if (*(char *)((long)param_1 + 0xc5) != '\0') {
        lVar23 = param_1[0x16];
        iVar17 = *(int *)(lVar23 + 0xbc);
        if (iVar17 != 0) {
          uVar3 = *(undefined4 *)(lVar23 + 0xb8);
          if (iVar10 < *(int *)((long)plVar15 + 0x9c)) {
            local_44 = iVar10 + 1;
            lVar13 = (long)iVar10;
            *(int *)(plVar15 + 0x13) = local_44;
            lVar11 = plVar15[0x12];
            *(undefined4 *)(lVar11 + 4 + lVar13 * 0x18) = uVar3;
            *(undefined8 *)(lVar11 + 8 + lVar13 * 0x18) = 0;
            *(undefined8 *)(lVar11 + 0x10 + lVar13 * 0x18) = 0;
            *(undefined4 *)(lVar11 + lVar13 * 0x18) = 0x26;
          }
          else {
            iVar10 = growOp3(plVar15,0x26,uVar3,0,0);
            iVar17 = *(int *)(lVar23 + 0xbc);
            local_44 = iVar10 + 1;
          }
          iVar4 = *(int *)(lVar23 + 0xc0);
          iVar19 = 0;
          iVar20 = iVar19;
          if (0 < iVar17) {
            do {
              iVar20 = iVar19 + 1;
              sqlite3VdbeAddOp3(plVar15,0x5c,*(undefined4 *)(lVar23 + 0xb8),iVar19,iVar19 + iVar4);
              iVar19 = iVar20;
            } while (iVar20 < *(int *)(lVar23 + 0xbc));
          }
          sqlite3VdbeAddOp3(plVar15,0x52,iVar4,iVar20,0);
          sqlite3VdbeAddOp3(plVar15,5,*(undefined4 *)(lVar23 + 0xb8),local_44,0);
          iVar17 = (int)plVar15[0x13];
          lVar11 = (long)iVar17;
          if (iVar10 < 0) {
            iVar10 = iVar17 + -1;
          }
          puVar12 = &dummy_68;
          if (*(char *)(*plVar15 + 99) == '\0') {
            puVar12 = (undefined1 *)(plVar15[0x12] + (long)iVar10 * 0x18);
          }
          *(int *)(puVar12 + 8) = iVar17;
        }
      }
      if ((int)lVar11 < *(int *)((long)plVar15 + 0x9c)) {
        *(int *)(plVar15 + 0x13) = (int)lVar11 + 1;
        lVar23 = plVar15[0x12];
        *(undefined8 *)(lVar23 + lVar11 * 0x18) = 0x45;
        *(undefined8 *)(lVar23 + 8 + lVar11 * 0x18) = 0;
        *(undefined8 *)(lVar23 + 0x10 + lVar11 * 0x18) = 0;
      }
      else {
        growOp3(plVar15,0x45,0,0,0);
      }
      if (*(char *)(lVar5 + 99) != '\0') goto LAB_00477049;
      uVar16 = *(uint *)((long)param_1 + 0x74);
      if ((uVar16 == 0) && (param_1[0xb] == 0)) {
        if ((int)param_1[6] != 0) goto LAB_00477049;
      }
      else {
        puVar12 = &dummy_68;
        if (*(char *)(*plVar15 + 99) == '\0') {
          puVar12 = (undefined1 *)plVar15[0x12];
        }
        iVar10 = *(int *)(lVar5 + 0x28);
        *(int *)(puVar12 + 8) = (int)plVar15[0x13];
        if (0 < iVar10) {
          uVar21 = 0;
          while( true ) {
            uVar9 = 1 << ((byte)uVar21 & 0x1f);
            if ((uVar9 & uVar16) != 0) {
              *(uint *)(plVar15 + 0x1a) = *(uint *)(plVar15 + 0x1a) | uVar9;
              if ((uVar21 != 1) &&
                 (*(char *)(*(long *)(*(long *)(*plVar15 + 0x20) + 8 + uVar21 * 0x20) + 0x11) !=
                  '\0')) {
                *(uint *)((long)plVar15 + 0xd4) = *(uint *)((long)plVar15 + 0xd4) | uVar9;
              }
              puVar6 = *(undefined4 **)(*(long *)(lVar5 + 0x20) + 0x18 + uVar21 * 0x20);
              sqlite3VdbeAddOp4Int
                        (plVar15,2,uVar21 & 0xffffffff,(uVar9 & *(uint *)(param_1 + 0xe)) != 0,
                         *puVar6,puVar6[1]);
              if ((*(char *)(lVar5 + 0xc5) == '\0') && (0 < (int)plVar15[0x13])) {
                *(undefined2 *)(plVar15[0x12] + ((long)(int)plVar15[0x13] * 3 + -3) * 8 + 2) = 1;
              }
            }
            uVar21 = uVar21 + 1;
            if (*(int *)(lVar5 + 0x28) <= (int)uVar21) break;
            uVar16 = *(uint *)((long)param_1 + 0x74);
          }
        }
        lVar11 = 0;
        if (0 < (int)param_1[0x22]) {
          do {
            for (plVar18 = *(long **)(*(long *)(param_1[0x2d] + lVar11 * 8) + 0x50);
                (plVar18 != (long *)0x0 && (lVar5 != *plVar18)); plVar18 = (long *)plVar18[5]) {
            }
            iVar10 = (int)plVar15[0x13];
            if (iVar10 < *(int *)((long)plVar15 + 0x9c)) {
              *(int *)(plVar15 + 0x13) = iVar10 + 1;
              lVar13 = (long)iVar10;
              lVar23 = plVar15[0x12];
              *(undefined8 *)(lVar23 + lVar13 * 0x18) = 0xa8;
              *(undefined8 *)(lVar23 + 8 + lVar13 * 0x18) = 0;
              *(undefined8 *)(lVar23 + 0x10 + lVar13 * 0x18) = 0;
            }
            else {
              iVar10 = growOp3(plVar15,0xa8,0,0,0);
            }
            lVar11 = lVar11 + 1;
            sqlite3VdbeChangeP4(plVar15,iVar10,plVar18);
          } while ((int)lVar11 < (int)param_1[0x22]);
        }
        lVar11 = param_1[2];
        lVar23 = 0;
        *(undefined4 *)(param_1 + 0x22) = 0;
        if (0 < (int)param_1[0x11]) {
          do {
            iVar10 = *(int *)(lVar11 + 0x98);
            puVar1 = (undefined8 *)(param_1[0x12] + lVar23 * 0x18);
            uVar24 = *puVar1;
            uVar7 = puVar1[2];
            bVar2 = *(byte *)(puVar1 + 1);
            if (iVar10 < *(int *)(lVar11 + 0x9c)) {
              *(int *)(lVar11 + 0x98) = iVar10 + 1;
              lVar14 = (long)iVar10;
              lVar13 = *(long *)(lVar11 + 0x90);
              *(undefined8 *)(lVar13 + 4 + lVar14 * 0x18) = uVar24;
              *(uint *)(lVar13 + 0xc + lVar14 * 0x18) = (uint)bVar2;
              *(undefined8 *)(lVar13 + 0x10 + lVar14 * 0x18) = 0;
              *(undefined4 *)(lVar13 + lVar14 * 0x18) = 0xa7;
            }
            else {
              iVar10 = growOp3(lVar11,0xa7,*(undefined4 *)puVar1,*(undefined4 *)((long)puVar1 + 4));
            }
            lVar23 = lVar23 + 1;
            sqlite3VdbeChangeP4(lVar11,iVar10,uVar7,0xffffffff);
          } while ((int)lVar23 < (int)param_1[0x11]);
          lVar11 = param_1[2];
        }
        plVar18 = (long *)param_1[0x13];
        if (plVar18 != (long *)0x0) {
          lVar23 = *param_1;
          do {
            iVar10 = *(int *)((long)plVar18 + 0x14);
            sqlite3OpenTable(param_1,0,(long)(int)plVar18[2],
                             *(undefined8 *)
                              (*(long *)((long)(int)plVar18[2] * 0x20 + *(long *)(lVar23 + 0x20) +
                                        0x18) + 0x68),100);
            sqlite3VdbeLoadString(lVar11,iVar10 + -1,*(undefined8 *)plVar18[1]);
            lVar13 = sqlite3VdbeAddOpList_constprop_0(lVar11,0xc,autoInc_67);
            if (lVar13 == 0) break;
            *(int *)(lVar13 + 0x3c) = iVar10;
            uVar24 = CONCAT44(iVar10 + 2,iVar10);
            *(int *)(lVar13 + 0x4c) = iVar10 + -1;
            *(undefined8 *)(lVar13 + 8) = uVar24;
            *(undefined8 *)(lVar13 + 0xac) = uVar24;
            iVar17 = *(int *)((long)param_1 + 0x34);
            *(int *)(lVar13 + 0x54) = iVar10;
            *(undefined2 *)(lVar13 + 0x4a) = 0x10;
            *(int *)(lVar13 + 0x68) = iVar10 + 1;
            *(int *)(lVar13 + 0x84) = iVar10;
            *(int *)(lVar13 + 0x94) = iVar10;
            *(int *)(lVar13 + 0xf8) = iVar10;
            if (iVar17 == 0) {
              *(undefined4 *)((long)param_1 + 0x34) = 1;
            }
            plVar18 = (long *)*plVar18;
          } while (plVar18 != (long *)0x0);
        }
        piVar8 = (int *)param_1[0xb];
        if ((piVar8 != (int *)0x0) && (*(undefined1 *)((long)param_1 + 0x23) = 0, 0 < *piVar8)) {
          piVar22 = piVar8 + 2;
          local_48 = 0;
          do {
            if ((0 < piVar22[5]) && (param_1[2] != 0)) {
              sqlite3ExprCode_part_0(param_1,*(undefined8 *)piVar22);
            }
            local_48 = local_48 + 1;
            piVar22 = piVar22 + 6;
          } while (local_48 < *piVar8);
        }
        if (*(char *)((long)param_1 + 0xc5) != '\0') {
          iVar10 = *(int *)(param_1[0x16] + 0xbc);
          if (iVar10 != 0) {
            sqlite3VdbeAddOp3(plVar15,0x73,*(undefined4 *)(param_1[0x16] + 0xb8),iVar10,0);
          }
        }
        sqlite3VdbeGoto_isra_0(plVar15,1);
        if (((int)param_1[6] != 0) || (*(char *)(lVar5 + 99) != '\0')) goto LAB_00477049;
      }
      sqlite3VdbeMakeReady(plVar15,param_1);
    }
    *(undefined4 *)(param_1 + 3) = 0x65;
  }
  else {
    if ((int)param_1[3] != 0) {
      return;
    }
LAB_00477049:
    *(undefined4 *)(param_1 + 3) = 1;
  }
  return;
}

