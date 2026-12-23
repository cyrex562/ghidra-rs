
void updateAccumulator(long *param_1,int param_2,undefined1 *param_3,undefined4 param_4)

{
  bool bVar1;
  int iVar2;
  byte bVar3;
  undefined4 uVar4;
  int iVar5;
  int iVar6;
  undefined1 uVar7;
  long lVar8;
  undefined8 uVar9;
  undefined4 *puVar10;
  undefined8 *puVar11;
  undefined1 *puVar12;
  long *plVar13;
  long *plVar14;
  int iVar15;
  uint uVar16;
  int iVar17;
  int *piVar18;
  int local_64;
  
  plVar13 = (long *)param_1[2];
  *param_3 = 1;
  if (*(int *)(param_3 + 0x38) < 1) {
LAB_010c01c4:
    iVar5 = 0;
    if ((param_2 == 0) || (local_64 = param_2, *(int *)(param_3 + 0x2c) == 0)) goto LAB_010c0228;
  }
  else {
    plVar14 = *(long **)(param_3 + 0x30);
    iVar5 = 0;
    local_64 = 0;
    do {
      lVar8 = *plVar14;
      piVar18 = *(int **)(lVar8 + 0x20);
      if ((*(byte *)(lVar8 + 7) & 1) == 0) {
        uVar16 = 0;
        if (piVar18 == (int *)0x0) goto LAB_010bffa0;
LAB_010bfddc:
        iVar17 = *piVar18;
        if (iVar17 == 1) {
          if (*(char *)((long)param_1 + 0x1f) == '\0') {
            iVar15 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = iVar15;
          }
          else {
            bVar3 = *(char *)((long)param_1 + 0x1f) - 1;
            *(byte *)((long)param_1 + 0x1f) = bVar3;
            iVar15 = *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200);
          }
        }
        else if ((int)param_1[5] < iVar17) {
          iVar15 = (int)param_1[7] + 1;
          *(int *)(param_1 + 7) = (int)param_1[7] + iVar17;
        }
        else {
          iVar15 = *(int *)((long)param_1 + 0x2c);
          *(int *)(param_1 + 5) = (int)param_1[5] - iVar17;
          *(int *)((long)param_1 + 0x2c) = iVar15 + iVar17;
        }
        sqlite3ExprCodeExprList(param_1,piVar18,iVar15,0,1);
        iVar6 = *(int *)((long)plVar14 + 0x14);
        if (-1 < iVar6) {
          if (uVar16 == 0) {
            uVar16 = *(int *)((long)param_1 + 0x44) - 1;
            *(uint *)((long)param_1 + 0x44) = uVar16;
          }
          uVar4 = codeDistinct(param_1,param_4,iVar6,uVar16,piVar18,iVar15);
          *(undefined4 *)((long)plVar14 + 0x14) = uVar4;
        }
        if ((*(byte *)(plVar14[1] + 4) >> 5 & 1) != 0) {
          if (iVar17 < 1) goto LAB_010bffc0;
          piVar18 = piVar18 + 2;
          iVar6 = 1;
          do {
            lVar8 = sqlite3ExprCollSeq(param_1,*(undefined8 *)piVar18);
            if (lVar8 != 0) break;
            bVar1 = iVar6 < iVar17;
            piVar18 = piVar18 + 6;
            iVar6 = iVar6 + 1;
          } while (bVar1);
          if (lVar8 == 0) goto LAB_010bffc0;
          goto joined_r0x010bff58;
        }
      }
      else {
        uVar9 = *(undefined8 *)(*(long *)(lVar8 + 0x40) + 0x48);
        if (((*(int *)(param_3 + 0x2c) != 0) && (param_2 != 0)) &&
           ((*(uint *)(plVar14[1] + 4) >> 5 & 1) != 0)) {
          if (local_64 == 0) {
            local_64 = (int)param_1[7] + 1;
            *(int *)(param_1 + 7) = local_64;
          }
          iVar17 = (int)plVar13[0x13];
          if (iVar17 < *(int *)((long)plVar13 + 0x9c)) {
            puVar10 = (undefined4 *)(plVar13[0x12] + (long)iVar17 * 0x18);
            *(int *)(plVar13 + 0x13) = iVar17 + 1;
            *puVar10 = 0x4e;
            puVar10[1] = param_2;
            *(undefined8 *)(puVar10 + 4) = 0;
            puVar10[2] = local_64;
            puVar10[3] = 0;
          }
          else {
            growOp3(plVar13,0x4e,param_2,local_64,0);
          }
        }
        uVar16 = *(int *)((long)param_1 + 0x44) - 1;
        *(uint *)((long)param_1 + 0x44) = uVar16;
        sqlite3ExprIfFalse(param_1,uVar9,uVar16,0x10);
        if (piVar18 != (int *)0x0) goto LAB_010bfddc;
LAB_010bffa0:
        iVar17 = 0;
        iVar15 = 0;
        if ((*(byte *)(plVar14[1] + 4) >> 5 & 1) == 0) {
          iVar15 = 0;
        }
        else {
LAB_010bffc0:
          lVar8 = *(long *)(*param_1 + 0x10);
joined_r0x010bff58:
          if (local_64 == 0) {
            if (*(int *)(param_3 + 0x2c) == 0) {
              local_64 = 0;
            }
            else {
              local_64 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = local_64;
            }
          }
          sqlite3VdbeAddOp4(plVar13,0x53,local_64,0,0,lVar8,0xfffffffe);
        }
      }
      iVar6 = (int)plVar13[0x13];
      lVar8 = plVar14[2];
      if (iVar6 < *(int *)((long)plVar13 + 0x9c)) {
        puVar11 = (undefined8 *)(plVar13[0x12] + (long)iVar6 * 0x18);
        *(int *)(plVar13 + 0x13) = iVar6 + 1;
        *puVar11 = 0xa0;
        *(int *)(puVar11 + 1) = iVar15;
        *(int *)((long)puVar11 + 0xc) = (int)lVar8;
        puVar11[2] = 0;
      }
      else {
        growOp3(plVar13,0xa0,0,iVar15);
      }
      lVar8 = *plVar13;
      puVar11 = (undefined8 *)plVar14[1];
      if (*(char *)(lVar8 + 99) == '\0') {
        lVar8 = plVar13[0x12] + (long)(int)plVar13[0x13] * 0x18;
        *(undefined1 *)(lVar8 + -0x17) = 0xf8;
        *(undefined8 **)(lVar8 + -8) = puVar11;
      }
      else if ((*(byte *)((long)puVar11 + 4) >> 4 & 1) != 0) {
        if (*(long *)(lVar8 + 0x2f8) == 0) {
          if (puVar11 < *(undefined8 **)(lVar8 + 0x1e8)) {
            if (puVar11 < *(undefined8 **)(lVar8 + 0x1d8)) {
              if (puVar11 < *(undefined8 **)(lVar8 + 0x1e0)) goto LAB_010c0140;
              uVar9 = *(undefined8 *)(lVar8 + 0x1c0);
              *(undefined8 **)(lVar8 + 0x1c0) = puVar11;
              *puVar11 = uVar9;
            }
            else {
              uVar9 = *(undefined8 *)(lVar8 + 0x1d0);
              *(undefined8 **)(lVar8 + 0x1d0) = puVar11;
              *puVar11 = uVar9;
            }
          }
          else {
LAB_010c0140:
            if (sqlite3Config != 0) {
              iVar6 = (*DAT_01118580)(puVar11);
              sqlite3Stat = sqlite3Stat - iVar6;
              DAT_0111a540 = DAT_0111a540 + -1;
            }
            (*DAT_01118570)(puVar11);
          }
        }
        else {
          measureAllocationSize();
        }
      }
      if (0 < (int)*(uint *)(plVar13 + 0x13)) {
        *(ushort *)(plVar13[0x12] + (ulong)*(uint *)(plVar13 + 0x13) * 0x18 + -0x16) =
             (ushort)iVar17 & 0xff;
      }
      if (iVar17 == 1) {
        if ((iVar15 != 0) && (bVar3 = *(byte *)((long)param_1 + 0x1f), bVar3 < 8)) {
          *(byte *)((long)param_1 + 0x1f) = bVar3 + 1;
          *(int *)((long)param_1 + (ulong)bVar3 * 4 + 200) = iVar15;
        }
      }
      else if ((int)param_1[5] < iVar17) {
        *(int *)(param_1 + 5) = iVar17;
        *(int *)((long)param_1 + 0x2c) = iVar15;
      }
      if (uVar16 != 0) {
        lVar8 = plVar13[3];
        if (*(int *)(lVar8 + 0x44) + *(int *)(lVar8 + 0x48) < 0) {
          resizeResolveLabel(lVar8,plVar13);
        }
        else {
          *(int *)(*(long *)(lVar8 + 0x50) + (long)(int)~uVar16 * 4) = (int)plVar13[0x13];
        }
      }
      iVar5 = iVar5 + 1;
      plVar14 = plVar14 + 4;
    } while (iVar5 < *(int *)(param_3 + 0x38));
    if (local_64 == 0) goto LAB_010c01c4;
  }
  iVar5 = (int)plVar13[0x13];
  if (iVar5 < *(int *)((long)plVar13 + 0x9c)) {
    puVar10 = (undefined4 *)(plVar13[0x12] + (long)iVar5 * 0x18);
    *(int *)(plVar13 + 0x13) = iVar5 + 1;
    *puVar10 = 0x12;
    puVar10[1] = local_64;
    *(undefined8 *)(puVar10 + 2) = 0;
    *(undefined8 *)(puVar10 + 4) = 0;
  }
  else {
    iVar5 = growOp3(plVar13,0x12,local_64,0,0);
  }
LAB_010c0228:
  if (0 < *(int *)(param_3 + 0x2c)) {
    iVar17 = 0;
    piVar18 = (int *)(*(long *)(param_3 + 0x20) + 0x14);
    do {
      if (param_1[2] != 0) {
        lVar8 = *(long *)(piVar18 + -3);
        iVar15 = *piVar18;
        iVar6 = sqlite3ExprCodeTarget(param_1,lVar8,iVar15);
        if (iVar6 != iVar15) {
          if ((lVar8 == 0) || ((*(byte *)(lVar8 + 6) >> 5 & 1) == 0)) {
            uVar7 = 0x4f;
          }
          else {
            uVar7 = 0x4e;
          }
          lVar8 = param_1[2];
          iVar2 = *(int *)(lVar8 + 0x98);
          if (iVar2 < *(int *)(lVar8 + 0x9c)) {
            puVar12 = (undefined1 *)(*(long *)(lVar8 + 0x90) + (long)iVar2 * 0x18);
            *(int *)(lVar8 + 0x98) = iVar2 + 1;
            *puVar12 = uVar7;
            *(undefined2 *)(puVar12 + 2) = 0;
            *(int *)(puVar12 + 4) = iVar6;
            *(int *)(puVar12 + 8) = iVar15;
            *(undefined4 *)(puVar12 + 0xc) = 0;
            *(undefined8 *)(puVar12 + 0x10) = 0;
            puVar12[1] = 0;
          }
          else {
            growOp3();
          }
        }
      }
      iVar17 = iVar17 + 1;
      piVar18 = piVar18 + 8;
    } while (iVar17 < *(int *)(param_3 + 0x2c));
  }
  *param_3 = 0;
  if (iVar5 != 0) {
    iVar17 = (int)plVar13[0x13] + -1;
    if (iVar5 == iVar17) {
      *(int *)(plVar13 + 0x13) = iVar5;
    }
    else {
      if (*(char *)(*plVar13 + 99) == '\0') {
        if (-1 < iVar5) {
          iVar17 = iVar5;
        }
        puVar12 = (undefined1 *)(plVar13[0x12] + (long)iVar17 * 0x18);
      }
      else {
        puVar12 = &sqlite3VdbeGetOp_dummy;
      }
      *(int *)(puVar12 + 8) = (int)plVar13[0x13];
    }
  }
  return;
}

