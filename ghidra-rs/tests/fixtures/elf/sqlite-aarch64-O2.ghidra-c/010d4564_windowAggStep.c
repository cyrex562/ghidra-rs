
void windowAggStep(undefined8 *param_1,long param_2,undefined4 param_3,uint param_4,int param_5)

{
  int iVar1;
  char cVar2;
  byte bVar3;
  int iVar4;
  int iVar5;
  int iVar6;
  undefined4 uVar7;
  undefined1 uVar8;
  long lVar9;
  int *piVar10;
  undefined8 uVar11;
  int iVar12;
  undefined4 *puVar13;
  undefined1 *puVar14;
  char *pcVar15;
  int iVar16;
  long *plVar17;
  long *plVar18;
  undefined8 *puVar19;
  long lVar20;
  int iVar21;
  int local_80;
  
  plVar18 = (long *)*param_1;
  plVar17 = (long *)plVar18[2];
  if (plVar17 == (long *)0x0) {
    if ((plVar18[0x14] == 0) && ((*(byte *)(*plVar18 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)plVar18 + 0x23) = 1;
    }
    plVar17 = (long *)sqlite3VdbeCreate(plVar18);
  }
  if (param_2 != 0) {
    uVar8 = 0x9f;
    if (param_4 == 0) {
      uVar8 = 0xa0;
    }
    lVar20 = param_2;
    do {
      puVar19 = *(undefined8 **)(lVar20 + 0x50);
      if ((*(char *)(lVar20 + 0x8c) == '\0') &&
         (piVar10 = *(int **)(*(long *)(lVar20 + 0x70) + 0x20), piVar10 != (int *)0x0)) {
        iVar4 = *piVar10;
        if (0 < iVar4) {
          iVar12 = 0;
          do {
            if (iVar12 == 1) {
              iVar6 = (int)plVar17[0x13];
              if ((char *)puVar19[7] != "nth_value") goto LAB_010d4760;
              uVar7 = *(undefined4 *)(param_2 + 0x58);
              iVar16 = *(int *)(lVar20 + 0x7c) + 1;
              if (*(int *)((long)plVar17 + 0x9c) <= iVar6) {
                iVar6 = param_5 + 1;
                goto LAB_010d4788;
              }
              puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar6 * 0x18);
              *(int *)(plVar17 + 0x13) = iVar6 + 1;
              *puVar13 = 0x5c;
              puVar13[1] = uVar7;
              *(undefined8 *)(puVar13 + 4) = 0;
              puVar13[2] = iVar16;
              puVar13[3] = param_5 + 1;
            }
            else {
              iVar6 = (int)plVar17[0x13];
LAB_010d4760:
              iVar16 = iVar12 + *(int *)(lVar20 + 0x7c);
              if (iVar6 < *(int *)((long)plVar17 + 0x9c)) {
                puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar6 * 0x18);
                *(int *)(plVar17 + 0x13) = iVar6 + 1;
                *puVar13 = 0x5c;
                puVar13[1] = param_3;
                puVar13[2] = iVar16;
                puVar13[3] = param_5 + iVar12;
                *(undefined8 *)(puVar13 + 4) = 0;
              }
              else {
                iVar6 = param_5 + iVar12;
                uVar7 = param_3;
LAB_010d4788:
                growOp3(plVar17,0x5c,uVar7,iVar16,iVar6);
              }
            }
            iVar12 = iVar12 + 1;
          } while (iVar4 != iVar12);
        }
      }
      else {
        iVar4 = 0;
      }
      if (((*(int *)(param_2 + 0x84) == 0) && ((*(byte *)((long)puVar19 + 5) >> 4 & 1) != 0)) &&
         (*(char *)(lVar20 + 0x21) != 'Z')) {
        iVar6 = (int)plVar17[0x13];
        if (iVar6 < *(int *)((long)plVar17 + 0x9c)) {
          puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar6 * 0x18);
          *(int *)(plVar17 + 0x13) = iVar6 + 1;
          *puVar13 = 0x32;
          puVar13[1] = param_5;
          *(undefined8 *)(puVar13 + 2) = 0;
          *(undefined8 *)(puVar13 + 4) = 0;
          if (param_4 == 0) goto LAB_010d49bc;
LAB_010d4818:
          iVar4 = (int)plVar17[0x13];
          uVar7 = *(undefined4 *)(lVar20 + 100);
          if (iVar4 < *(int *)((long)plVar17 + 0x9c)) {
            puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar4 * 0x18);
            *(int *)(plVar17 + 0x13) = iVar4 + 1;
            *puVar13 = 0x19;
            puVar13[1] = uVar7;
            puVar13[2] = 0;
            puVar13[3] = param_5;
            *(undefined8 *)(puVar13 + 4) = 0;
          }
          else {
            iVar4 = growOp3(plVar17,0x19,uVar7,0,param_5);
          }
          if (*(char *)(*plVar17 + 99) == '\0') {
            lVar9 = plVar17[0x12] + (long)iVar4 * 0x18;
            *(undefined1 *)(lVar9 + 1) = 0xfd;
            *(undefined4 *)(lVar9 + 0x10) = 1;
          }
          iVar4 = (int)plVar17[0x13];
          uVar7 = *(undefined4 *)(lVar20 + 100);
          if (iVar4 < *(int *)((long)plVar17 + 0x9c)) {
            puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar4 * 0x18);
            *(int *)(plVar17 + 0x13) = iVar4 + 1;
            *puVar13 = 0x80;
            puVar13[1] = uVar7;
            *(undefined8 *)(puVar13 + 2) = 0;
            *(undefined8 *)(puVar13 + 4) = 0;
          }
          else {
            growOp3(plVar17,0x80,uVar7,0,0);
          }
          puVar14 = &sqlite3VdbeGetOp_dummy;
          iVar4 = (int)plVar17[0x13];
          if (*(char *)(*plVar17 + 99) == '\0') {
            iVar12 = -2;
            if (iVar4 < 2) {
              iVar12 = -1;
            }
            puVar14 = (undefined1 *)(plVar17[0x12] + (long)(iVar12 + iVar4) * 0x18);
          }
          *(int *)(puVar14 + 8) = iVar4;
        }
        else {
          iVar6 = growOp3(plVar17,0x32,param_5,0,0);
          if (param_4 != 0) goto LAB_010d4818;
LAB_010d49bc:
          iVar12 = (int)plVar17[0x13];
          iVar4 = *(int *)(lVar20 + 0x68) + 1;
          if (iVar12 < *(int *)((long)plVar17 + 0x9c)) {
            puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar12 * 0x18);
            *(int *)(plVar17 + 0x13) = iVar12 + 1;
            *puVar13 = 0x54;
            puVar13[1] = iVar4;
            *(undefined8 *)(puVar13 + 2) = 1;
            *(undefined8 *)(puVar13 + 4) = 0;
          }
          else {
            growOp3(plVar17,0x54,iVar4,1,0);
          }
          iVar4 = (int)plVar17[0x13];
          uVar7 = *(undefined4 *)(lVar20 + 0x68);
          if (iVar4 < *(int *)((long)plVar17 + 0x9c)) {
            puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar4 * 0x18);
            *(int *)(plVar17 + 0x13) = iVar4 + 1;
            *puVar13 = 0x4f;
            puVar13[1] = param_5;
            puVar13[2] = uVar7;
            puVar13[3] = 0;
            *(undefined8 *)(puVar13 + 4) = 0;
          }
          else {
            growOp3(plVar17,0x4f,param_5,uVar7,0);
          }
          iVar4 = (int)plVar17[0x13];
          iVar12 = *(int *)(lVar20 + 0x68);
          if (iVar4 < *(int *)((long)plVar17 + 0x9c)) {
            puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar4 * 0x18);
            *(int *)(plVar17 + 0x13) = iVar4 + 1;
            *puVar13 = 0x5f;
            puVar13[1] = iVar12;
            puVar13[2] = 2;
            puVar13[3] = iVar12 + 2;
            *(undefined8 *)(puVar13 + 4) = 0;
          }
          else {
            growOp3(plVar17,0x5f,iVar12,2);
          }
          iVar12 = (int)plVar17[0x13];
          uVar7 = *(undefined4 *)(lVar20 + 100);
          iVar4 = *(int *)(lVar20 + 0x68) + 2;
          if (iVar12 < *(int *)((long)plVar17 + 0x9c)) {
            puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar12 * 0x18);
            *(int *)(plVar17 + 0x13) = iVar12 + 1;
            *puVar13 = 0x88;
            puVar13[1] = uVar7;
            puVar13[2] = iVar4;
            puVar13[3] = 0;
            *(undefined8 *)(puVar13 + 4) = 0;
          }
          else {
            growOp3(plVar17,0x88,uVar7,iVar4,0);
          }
        }
        puVar14 = &sqlite3VdbeGetOp_dummy;
        iVar4 = (int)plVar17[0x13];
        if (*(char *)(*plVar17 + 99) == '\0') {
          iVar12 = iVar4 + -1;
          if (-1 < iVar6) {
            iVar12 = iVar6;
          }
LAB_010d4f64:
          puVar14 = (undefined1 *)(plVar17[0x12] + (long)iVar12 * 0x18);
        }
LAB_010d4f70:
        *(int *)(puVar14 + 8) = iVar4;
      }
      else if (*(int *)(lVar20 + 0x68) == 0) {
        if ((code *)puVar19[3] != noopStepFunc) {
          if (*(long *)(lVar20 + 0x48) == 0) {
            local_80 = 0;
          }
          else {
            if (*(char *)((long)plVar18 + 0x1f) == '\0') {
              iVar12 = (int)plVar18[7] + 1;
              *(int *)(plVar18 + 7) = iVar12;
            }
            else {
              bVar3 = *(char *)((long)plVar18 + 0x1f) - 1;
              *(byte *)((long)plVar18 + 0x1f) = bVar3;
              iVar12 = *(int *)((long)plVar18 + (ulong)bVar3 * 4 + 200);
            }
            iVar16 = (int)plVar17[0x13];
            iVar6 = *(int *)(lVar20 + 0x7c) + iVar4;
            if (iVar16 < *(int *)((long)plVar17 + 0x9c)) {
              puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar16 * 0x18);
              *(int *)(plVar17 + 0x13) = iVar16 + 1;
              *puVar13 = 0x5c;
              puVar13[1] = param_3;
              puVar13[2] = iVar6;
              puVar13[3] = iVar12;
              *(undefined8 *)(puVar13 + 4) = 0;
            }
            else {
              growOp3(plVar17,0x5c,param_3,iVar6,iVar12);
            }
            local_80 = (int)plVar17[0x13];
            if (local_80 < *(int *)((long)plVar17 + 0x9c)) {
              puVar13 = (undefined4 *)(plVar17[0x12] + (long)local_80 * 0x18);
              *(int *)(plVar17 + 0x13) = local_80 + 1;
              *puVar13 = 0x14;
              puVar13[1] = iVar12;
              *(undefined8 *)(puVar13 + 2) = 0x100000000;
              *(undefined8 *)(puVar13 + 4) = 0;
            }
            else {
              local_80 = growOp3(plVar17,0x14,iVar12,0,1);
            }
            if ((iVar12 != 0) && (bVar3 = *(byte *)((long)plVar18 + 0x1f), bVar3 < 8)) {
              *(byte *)((long)plVar18 + 0x1f) = bVar3 + 1;
              *(int *)((long)plVar18 + (ulong)bVar3 * 4 + 200) = iVar12;
            }
          }
          iVar12 = param_5;
          if (*(char *)(lVar20 + 0x8c) == '\0') {
LAB_010d4c04:
            bVar3 = *(byte *)((long)puVar19 + 4);
          }
          else {
            lVar9 = *(long *)(lVar20 + 0x70);
            iVar6 = (int)plVar17[0x13];
            iVar4 = **(int **)(lVar9 + 0x20);
            if (iVar4 == 1) {
              if (*(char *)((long)plVar18 + 0x1f) == '\0') {
                iVar12 = (int)plVar18[7] + 1;
                *(int *)(plVar18 + 7) = iVar12;
              }
              else {
                bVar3 = *(char *)((long)plVar18 + 0x1f) - 1;
                *(byte *)((long)plVar18 + 0x1f) = bVar3;
                iVar12 = *(int *)((long)plVar18 + (ulong)bVar3 * 4 + 200);
              }
            }
            else if ((int)plVar18[5] < iVar4) {
              iVar12 = (int)plVar18[7] + 1;
              *(int *)(plVar18 + 7) = (int)plVar18[7] + iVar4;
            }
            else {
              iVar12 = *(int *)((long)plVar18 + 0x2c);
              *(int *)(plVar18 + 5) = (int)plVar18[5] - iVar4;
              *(int *)((long)plVar18 + 0x2c) = iVar12 + iVar4;
            }
            piVar10 = *(int **)(lVar9 + 0x20);
            iVar16 = *piVar10;
            if (iVar16 < 1) goto LAB_010d4c04;
            lVar9 = plVar18[2];
            piVar10 = piVar10 + 2;
            iVar21 = iVar12;
            do {
              iVar5 = sqlite3ExprCodeTarget(plVar18,*(undefined8 *)piVar10,iVar21);
              if (iVar21 != iVar5) {
                iVar1 = *(int *)(lVar9 + 0x98);
                if (iVar1 < *(int *)(lVar9 + 0x9c)) {
                  puVar13 = (undefined4 *)(*(long *)(lVar9 + 0x90) + (long)iVar1 * 0x18);
                  *(int *)(lVar9 + 0x98) = iVar1 + 1;
                  *puVar13 = 0x4f;
                  puVar13[1] = iVar5;
                  puVar13[2] = iVar21;
                  puVar13[3] = 0;
                  *(undefined8 *)(puVar13 + 4) = 0;
                }
                else {
                  growOp3(lVar9,0x4f,iVar5,iVar21,0);
                }
              }
              iVar16 = iVar16 + -1;
              piVar10 = piVar10 + 6;
              iVar21 = iVar21 + 1;
            } while (iVar16 != 0);
            iVar16 = (int)plVar17[0x13];
            if (iVar6 < iVar16) {
              cVar2 = *(char *)(*plVar17 + 99);
              do {
                pcVar15 = &sqlite3VdbeGetOp_dummy;
                if (cVar2 == '\0') {
                  iVar21 = iVar16 + -1;
                  if (-1 < iVar6) {
                    iVar21 = iVar6;
                  }
                  pcVar15 = (char *)(plVar17[0x12] + (long)iVar21 * 0x18);
                }
                if ((*pcVar15 == '\\') && (*(int *)(pcVar15 + 4) == *(int *)(lVar20 + 0x58))) {
                  *(undefined4 *)(pcVar15 + 4) = param_3;
                }
                iVar6 = iVar6 + 1;
              } while (iVar16 != iVar6);
              goto LAB_010d4c04;
            }
            bVar3 = *(byte *)((long)puVar19 + 4);
          }
          if ((bVar3 >> 5 & 1) != 0) {
            lVar9 = sqlite3ExprCollSeq(plVar18,*(undefined8 *)
                                                (*(long *)(*(long *)(lVar20 + 0x70) + 0x20) + 8));
            if (lVar9 == 0) {
              lVar9 = *(long *)(*plVar18 + 0x10);
            }
            sqlite3VdbeAddOp4(plVar17,0x53,0,0,0,lVar9,0xfffffffe);
          }
          iVar6 = (int)plVar17[0x13];
          uVar7 = *(undefined4 *)(lVar20 + 0x5c);
          if (iVar6 < *(int *)((long)plVar17 + 0x9c)) {
            puVar14 = (undefined1 *)(plVar17[0x12] + (long)iVar6 * 0x18);
            *(int *)(plVar17 + 0x13) = iVar6 + 1;
            *puVar14 = uVar8;
            *(undefined2 *)(puVar14 + 2) = 0;
            *(uint *)(puVar14 + 4) = param_4;
            *(int *)(puVar14 + 8) = iVar12;
            *(undefined4 *)(puVar14 + 0xc) = uVar7;
            *(undefined8 *)(puVar14 + 0x10) = 0;
            puVar14[1] = 0;
          }
          else {
            growOp3(plVar17,uVar8,param_4,iVar12);
          }
          lVar9 = *plVar17;
          if (*(char *)(lVar9 + 99) == '\0') {
            lVar9 = plVar17[0x12] + (long)(int)plVar17[0x13] * 0x18;
            *(undefined1 *)(lVar9 + -0x17) = 0xf8;
            *(undefined8 **)(lVar9 + -8) = puVar19;
          }
          else if ((*(byte *)((long)puVar19 + 4) >> 4 & 1) != 0) {
            if (*(long *)(lVar9 + 0x2f8) == 0) {
              if (puVar19 < *(undefined8 **)(lVar9 + 0x1e8)) {
                if (puVar19 < *(undefined8 **)(lVar9 + 0x1d8)) {
                  if (puVar19 < *(undefined8 **)(lVar9 + 0x1e0)) goto LAB_010d4de0;
                  uVar11 = *(undefined8 *)(lVar9 + 0x1c0);
                  *(undefined8 **)(lVar9 + 0x1c0) = puVar19;
                  *puVar19 = uVar11;
                }
                else {
                  uVar11 = *(undefined8 *)(lVar9 + 0x1d0);
                  *(undefined8 **)(lVar9 + 0x1d0) = puVar19;
                  *puVar19 = uVar11;
                }
              }
              else {
LAB_010d4de0:
                if (sqlite3Config != 0) {
                  iVar6 = (*DAT_01118580)(puVar19);
                  sqlite3Stat = sqlite3Stat - iVar6;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar19);
              }
            }
            else {
              measureAllocationSize(lVar9,puVar19);
            }
          }
          if (0 < (int)*(uint *)(plVar17 + 0x13)) {
            *(ushort *)(plVar17[0x12] + (ulong)*(uint *)(plVar17 + 0x13) * 0x18 + -0x16) =
                 (ushort)iVar4 & 0xff;
          }
          if (*(char *)(lVar20 + 0x8c) != '\0') {
            if (iVar4 == 1) {
              if ((iVar12 != 0) && (bVar3 = *(byte *)((long)plVar18 + 0x1f), bVar3 < 8)) {
                *(byte *)((long)plVar18 + 0x1f) = bVar3 + 1;
                *(int *)((long)plVar18 + (ulong)bVar3 * 4 + 200) = iVar12;
              }
            }
            else if ((int)plVar18[5] < iVar4) {
              *(int *)(plVar18 + 5) = iVar4;
              *(int *)((long)plVar18 + 0x2c) = iVar12;
            }
          }
          if (local_80 == 0) goto LAB_010d4630;
          puVar14 = &sqlite3VdbeGetOp_dummy;
          iVar4 = (int)plVar17[0x13];
          if (*(char *)(*plVar17 + 99) == '\0') {
            iVar12 = iVar4 + -1;
            if (-1 < local_80) {
              iVar12 = local_80;
            }
            goto LAB_010d4f64;
          }
          goto LAB_010d4f70;
        }
      }
      else {
        iVar12 = (int)plVar17[0x13];
        iVar4 = (param_4 ^ 1) + *(int *)(lVar20 + 0x68);
        if (iVar12 < *(int *)((long)plVar17 + 0x9c)) {
          puVar13 = (undefined4 *)(plVar17[0x12] + (long)iVar12 * 0x18);
          *(int *)(plVar17 + 0x13) = iVar12 + 1;
          *puVar13 = 0x54;
          puVar13[1] = iVar4;
          *(undefined8 *)(puVar13 + 2) = 1;
          *(undefined8 *)(puVar13 + 4) = 0;
        }
        else {
          growOp3(plVar17,0x54,iVar4,1,0);
        }
      }
LAB_010d4630:
      lVar20 = *(long *)(lVar20 + 0x40);
    } while (lVar20 != 0);
  }
  return;
}

