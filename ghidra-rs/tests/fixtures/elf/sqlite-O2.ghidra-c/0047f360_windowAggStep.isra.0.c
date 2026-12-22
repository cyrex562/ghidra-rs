
void windowAggStep_isra_0(long *param_1,long param_2,undefined4 param_3,int param_4,uint param_5)

{
  char cVar1;
  int iVar2;
  int *piVar3;
  byte bVar4;
  uint uVar5;
  int iVar6;
  int iVar7;
  int iVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  long *plVar12;
  long lVar13;
  undefined1 *puVar14;
  int iVar15;
  long lVar16;
  char *pcVar17;
  
  plVar12 = (long *)param_1[2];
  if (plVar12 == (long *)0x0) {
    if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((long)param_1 + 0x23) = 1;
    }
    plVar12 = (long *)sqlite3VdbeCreate(param_1);
  }
  if (param_2 != 0) {
    lVar16 = param_2;
    do {
      lVar13 = *(long *)(lVar16 + 0x50);
      iVar8 = 0;
      if (((*(char *)(lVar16 + 0x8c) == '\0') &&
          (piVar3 = *(int **)(*(long *)(lVar16 + 0x70) + 0x20), piVar3 != (int *)0x0)) &&
         (iVar8 = *piVar3, 0 < iVar8)) {
        iVar15 = 0;
        do {
          while ((iVar7 = *(int *)(lVar16 + 0x7c), iVar15 != 1 ||
                 (*(char **)(lVar13 + 0x38) != "nth_value"))) {
            iVar2 = (int)plVar12[0x13];
            lVar9 = (long)iVar2;
            if (iVar2 < *(int *)((long)plVar12 + 0x9c)) {
              *(int *)(plVar12 + 0x13) = iVar2 + 1;
              lVar10 = plVar12[0x12];
              *(undefined4 *)(lVar10 + 4 + lVar9 * 0x18) = param_3;
              *(int *)(lVar10 + 8 + lVar9 * 0x18) = iVar7 + iVar15;
              *(uint *)(lVar10 + 0xc + lVar9 * 0x18) = param_5 + iVar15;
              *(undefined8 *)(lVar10 + 0x10 + lVar9 * 0x18) = 0;
              *(undefined4 *)(lVar10 + lVar9 * 0x18) = 0x5c;
            }
            else {
              growOp3(plVar12,0x5c,param_3);
            }
            iVar15 = iVar15 + 1;
            if (iVar8 == iVar15) goto LAB_0047f493;
          }
          iVar15 = 2;
          sqlite3VdbeAddOp3(plVar12,0x5c,*(undefined4 *)(param_2 + 0x58),iVar7 + 1,param_5 + 1);
        } while (iVar8 != 2);
      }
LAB_0047f493:
      if (((*(int *)(param_2 + 0x84) == 0) && ((*(byte *)(lVar13 + 5) & 0x10) != 0)) &&
         (*(char *)(lVar16 + 0x21) != 'Z')) {
        iVar8 = (int)plVar12[0x13];
        if (iVar8 < *(int *)((long)plVar12 + 0x9c)) {
          *(int *)(plVar12 + 0x13) = iVar8 + 1;
          lVar9 = (long)iVar8;
          lVar13 = plVar12[0x12];
          *(ulong *)(lVar13 + 4 + lVar9 * 0x18) = (ulong)param_5;
          *(undefined4 *)(lVar13 + 0xc + lVar9 * 0x18) = 0;
          *(undefined8 *)(lVar13 + 0x10 + lVar9 * 0x18) = 0;
          *(undefined4 *)(lVar13 + lVar9 * 0x18) = 0x32;
        }
        else {
          iVar8 = growOp3(plVar12,0x32,param_5,0,0);
        }
        if (param_4 == 0) {
          sqlite3VdbeAddOp3(plVar12,0x54,*(int *)(lVar16 + 0x68) + 1,1,0);
          sqlite3VdbeAddOp3(plVar12,0x4f,param_5,*(undefined4 *)(lVar16 + 0x68),0);
          sqlite3VdbeAddOp3(plVar12,0x5f,*(undefined4 *)(lVar16 + 0x68),2);
          sqlite3VdbeAddOp3(plVar12,0x88,*(undefined4 *)(lVar16 + 100),*(int *)(lVar16 + 0x68) + 2);
          iVar7 = (int)plVar12[0x13];
          if (iVar8 < 0) {
            iVar8 = iVar7 + -1;
          }
          puVar14 = &dummy_68;
          if (*(char *)(*plVar12 + 99) == '\0') {
            lVar13 = plVar12[0x12];
            goto LAB_0047f5a4;
          }
        }
        else {
          sqlite3VdbeAddOp4Int(plVar12,0x19,*(undefined4 *)(lVar16 + 100),0,param_5,1);
          sqlite3VdbeAddOp3(plVar12,0x80,*(undefined4 *)(lVar16 + 100),0);
          iVar7 = (int)plVar12[0x13];
          iVar15 = iVar7 + -2;
          if (iVar7 + -2 < 0) {
            iVar15 = iVar7 + -1;
          }
          if (*(char *)(*plVar12 + 99) == '\0') {
            lVar13 = plVar12[0x12];
            if (iVar8 < 0) {
              iVar8 = iVar7 + -1;
            }
            *(int *)(lVar13 + 8 + (long)iVar15 * 0x18) = iVar7;
LAB_0047f5a4:
            puVar14 = (undefined1 *)(lVar13 + (long)iVar8 * 0x18);
          }
          else {
            puVar14 = &dummy_68;
            DAT_004db508 = iVar7;
          }
        }
LAB_0047f7e9:
        *(int *)(puVar14 + 8) = iVar7;
      }
      else if (*(int *)(lVar16 + 0x68) == 0) {
        if (*(code **)(lVar13 + 0x18) != noopStepFunc) {
          iVar15 = 0;
          if (*(long *)(lVar16 + 0x48) != 0) {
            if (*(char *)((long)param_1 + 0x1f) == '\0') {
              iVar7 = (int)param_1[7] + 1;
              *(int *)(param_1 + 7) = iVar7;
            }
            else {
              bVar4 = *(char *)((long)param_1 + 0x1f) - 1;
              *(byte *)((long)param_1 + 0x1f) = bVar4;
              iVar7 = *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200);
            }
            sqlite3VdbeAddOp3(plVar12,0x5c,param_3,*(int *)(lVar16 + 0x7c) + iVar8,iVar7);
            iVar15 = (int)plVar12[0x13];
            if (iVar15 < *(int *)((long)plVar12 + 0x9c)) {
              *(int *)(plVar12 + 0x13) = iVar15 + 1;
              lVar10 = (long)iVar15;
              lVar9 = plVar12[0x12];
              *(int *)(lVar9 + 4 + lVar10 * 0x18) = iVar7;
              *(undefined8 *)(lVar9 + 8 + lVar10 * 0x18) = 0x100000000;
              *(undefined8 *)(lVar9 + 0x10 + lVar10 * 0x18) = 0;
              *(undefined4 *)(lVar9 + lVar10 * 0x18) = 0x14;
            }
            else {
              iVar15 = growOp3(plVar12,0x14,iVar7,0,1);
            }
            if (iVar7 != 0) {
              bVar4 = *(byte *)((long)param_1 + 0x1f);
              if (bVar4 < 8) {
                *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
                *(int *)((long)param_1 + (ulong)bVar4 * 4 + 200) = iVar7;
              }
            }
          }
          uVar5 = param_5;
          if (*(char *)(lVar16 + 0x8c) != '\0') {
            iVar7 = (int)plVar12[0x13];
            iVar8 = **(int **)(*(long *)(lVar16 + 0x70) + 0x20);
            uVar5 = sqlite3GetTempRange(param_1,iVar8);
            sqlite3ExprCodeExprList_isra_0();
            iVar2 = (int)plVar12[0x13];
            if (iVar7 < iVar2) {
              cVar1 = *(char *)(*plVar12 + 99);
              do {
                pcVar17 = &dummy_68;
                iVar6 = iVar7;
                if (iVar7 < 0) {
                  iVar6 = iVar2 + -1;
                }
                if (cVar1 == '\0') {
                  pcVar17 = (char *)(plVar12[0x12] + (long)iVar6 * 0x18);
                }
                if ((*pcVar17 == '\\') && (*(int *)(pcVar17 + 4) == *(int *)(lVar16 + 0x58))) {
                  *(undefined4 *)(pcVar17 + 4) = param_3;
                }
                iVar7 = iVar7 + 1;
              } while (iVar2 != iVar7);
            }
          }
          if ((*(byte *)(lVar13 + 4) & 0x20) != 0) {
            lVar9 = sqlite3ExprCollSeq(param_1,*(undefined8 *)
                                                (*(long *)(*(long *)(lVar16 + 0x70) + 0x20) + 8));
            if (lVar9 == 0) {
              iVar7 = (int)plVar12[0x13];
              lVar9 = *(long *)(*param_1 + 0x10);
              if (*(int *)((long)plVar12 + 0x9c) <= iVar7) goto LAB_0047fa53;
LAB_0047f85e:
              *(int *)(plVar12 + 0x13) = iVar7 + 1;
              lVar11 = (long)iVar7;
              lVar10 = plVar12[0x12];
              *(undefined8 *)(lVar10 + lVar11 * 0x18) = 0x53;
              *(undefined8 *)(lVar10 + 8 + lVar11 * 0x18) = 0;
              *(undefined8 *)(lVar10 + 0x10 + lVar11 * 0x18) = 0;
            }
            else {
              iVar7 = (int)plVar12[0x13];
              if (iVar7 < *(int *)((long)plVar12 + 0x9c)) goto LAB_0047f85e;
LAB_0047fa53:
              iVar7 = growOp3(plVar12,0x53,0,0,0);
            }
            sqlite3VdbeChangeP4(plVar12,iVar7,lVar9,0xfffffffe);
          }
          sqlite3VdbeAddOp3(plVar12,0xa0 - param_4);
          if (*(char *)(*plVar12 + 99) == '\0') {
            iVar7 = (int)plVar12[0x13];
            lVar9 = (long)iVar7 * 3 + -3;
            lVar10 = plVar12[0x12];
            *(undefined1 *)(lVar10 + 1 + lVar9 * 8) = 0xf8;
            *(long *)(lVar10 + 0x10 + lVar9 * 8) = lVar13;
          }
          else if ((*(byte *)(lVar13 + 4) & 0x10) == 0) {
            iVar7 = (int)plVar12[0x13];
          }
          else {
            sqlite3DbFreeNN(*plVar12,lVar13);
            iVar7 = (int)plVar12[0x13];
          }
          if (0 < iVar7) {
            *(ushort *)(plVar12[0x12] + ((long)iVar7 * 3 + -3) * 8 + 2) = (ushort)iVar8 & 0xff;
          }
          if (*(char *)(lVar16 + 0x8c) != '\0') {
            if (iVar8 == 1) {
              if (uVar5 != 0) {
                bVar4 = *(byte *)((long)param_1 + 0x1f);
                if (bVar4 < 8) {
                  *(byte *)((long)param_1 + 0x1f) = bVar4 + 1;
                  *(uint *)((long)param_1 + (ulong)bVar4 * 4 + 200) = uVar5;
                }
              }
            }
            else if ((int)param_1[5] < iVar8) {
              *(int *)(param_1 + 5) = iVar8;
              *(uint *)((long)param_1 + 0x2c) = uVar5;
            }
          }
          if (iVar15 != 0) {
            if (iVar15 < 0) {
              iVar15 = iVar7 + -1;
            }
            puVar14 = &dummy_68;
            if (*(char *)(*plVar12 + 99) == '\0') {
              puVar14 = (undefined1 *)(plVar12[0x12] + (long)iVar15 * 0x18);
            }
            goto LAB_0047f7e9;
          }
        }
      }
      else {
        sqlite3VdbeAddOp3(plVar12,0x54,(*(int *)(lVar16 + 0x68) + 1) - param_4,1,0);
      }
      lVar16 = *(long *)(lVar16 + 0x40);
    } while (lVar16 != 0);
  }
  return;
}

