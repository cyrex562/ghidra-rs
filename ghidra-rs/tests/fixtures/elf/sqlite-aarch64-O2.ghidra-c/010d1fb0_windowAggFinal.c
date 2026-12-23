
void windowAggFinal(long *param_1,int param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  int iVar3;
  long *plVar4;
  long lVar5;
  undefined8 *puVar6;
  undefined4 uVar7;
  undefined4 *puVar8;
  undefined8 uVar9;
  int iVar10;
  undefined1 *puVar11;
  long *plVar12;
  long lVar13;
  long lVar14;
  
  plVar4 = (long *)*param_1;
  lVar14 = param_1[1];
  plVar12 = (long *)plVar4[2];
  if (plVar12 == (long *)0x0) {
    if ((plVar4[0x14] == 0) && ((*(byte *)(*plVar4 + 0x5c) >> 3 & 1) == 0)) {
      *(undefined1 *)((long)plVar4 + 0x23) = 1;
    }
    plVar12 = (long *)sqlite3VdbeCreate();
  }
  if (lVar14 != 0) {
    lVar13 = lVar14;
    do {
      if (((*(int *)(lVar14 + 0x84) == 0) &&
          ((*(byte *)(*(long *)(lVar13 + 0x50) + 5) >> 4 & 1) != 0)) &&
         (*(char *)(lVar13 + 0x21) != 'Z')) {
        iVar3 = (int)plVar12[0x13];
        uVar7 = *(undefined4 *)(lVar13 + 0x60);
        if (iVar3 < *(int *)((long)plVar12 + 0x9c)) {
          puVar6 = (undefined8 *)(plVar12[0x12] + (long)iVar3 * 0x18);
          *(int *)(plVar12 + 0x13) = iVar3 + 1;
          *puVar6 = 0x49;
          *(undefined4 *)(puVar6 + 1) = uVar7;
          *(undefined4 *)((long)puVar6 + 0xc) = 0;
          puVar6[2] = 0;
        }
        else {
          growOp3(plVar12,0x49,0,uVar7,0);
        }
        iVar3 = (int)plVar12[0x13];
        uVar7 = *(undefined4 *)(lVar13 + 100);
        if (iVar3 < *(int *)((long)plVar12 + 0x9c)) {
          puVar8 = (undefined4 *)(plVar12[0x12] + (long)iVar3 * 0x18);
          *(int *)(plVar12 + 0x13) = iVar3 + 1;
          *puVar8 = 0x22;
          puVar8[1] = uVar7;
          *(undefined8 *)(puVar8 + 2) = 0;
          *(undefined8 *)(puVar8 + 4) = 0;
        }
        else {
          growOp3(plVar12,0x22,uVar7,0,0);
        }
        iVar3 = (int)plVar12[0x13];
        uVar7 = *(undefined4 *)(lVar13 + 0x60);
        uVar1 = *(undefined4 *)(lVar13 + 100);
        if (iVar3 < *(int *)((long)plVar12 + 0x9c)) {
          puVar8 = (undefined4 *)(plVar12[0x12] + (long)iVar3 * 0x18);
          *(int *)(plVar12 + 0x13) = iVar3 + 1;
          *puVar8 = 0x5c;
          puVar8[1] = uVar1;
          puVar8[2] = 0;
          puVar8[3] = uVar7;
          *(undefined8 *)(puVar8 + 4) = 0;
        }
        else {
          growOp3(plVar12,0x5c,uVar1,0);
        }
        puVar11 = &sqlite3VdbeGetOp_dummy;
        iVar3 = (int)plVar12[0x13];
        if (*(char *)(*plVar12 + 99) == '\0') {
          iVar10 = -2;
          if (iVar3 < 2) {
            iVar10 = -1;
          }
          puVar11 = (undefined1 *)(plVar12[0x12] + (long)(iVar10 + iVar3) * 0x18);
        }
        *(int *)(puVar11 + 8) = iVar3;
      }
      else if (*(int *)(lVar13 + 0x68) == 0) {
        puVar8 = *(undefined4 **)(*(long *)(lVar13 + 0x70) + 0x20);
        if (puVar8 == (undefined4 *)0x0) {
          uVar7 = 0;
          uVar1 = *(undefined4 *)(lVar13 + 0x5c);
        }
        else {
          uVar7 = *puVar8;
          uVar1 = *(undefined4 *)(lVar13 + 0x5c);
        }
        if (param_2 == 0) {
          iVar3 = (int)plVar12[0x13];
          uVar2 = *(undefined4 *)(lVar13 + 0x60);
          if (iVar3 < *(int *)((long)plVar12 + 0x9c)) {
            puVar8 = (undefined4 *)(plVar12[0x12] + (long)iVar3 * 0x18);
            *(int *)(plVar12 + 0x13) = iVar3 + 1;
            *puVar8 = 0xa2;
            puVar8[1] = uVar1;
            puVar8[2] = uVar7;
            puVar8[3] = uVar2;
            *(undefined8 *)(puVar8 + 4) = 0;
          }
          else {
            growOp3(plVar12,0xa2);
          }
          lVar5 = *plVar12;
          puVar6 = *(undefined8 **)(lVar13 + 0x50);
          if (*(char *)(lVar5 + 99) == '\0') {
            lVar5 = plVar12[0x12] + (long)(int)plVar12[0x13] * 0x18;
            *(undefined1 *)(lVar5 + -0x17) = 0xf8;
            *(undefined8 **)(lVar5 + -8) = puVar6;
          }
          else if ((*(byte *)((long)puVar6 + 4) >> 4 & 1) != 0) {
            if (*(long *)(lVar5 + 0x2f8) == 0) {
              if (puVar6 < *(undefined8 **)(lVar5 + 0x1e8)) {
                if (puVar6 < *(undefined8 **)(lVar5 + 0x1d8)) {
                  if (puVar6 < *(undefined8 **)(lVar5 + 0x1e0)) goto LAB_010d23bc;
                  uVar9 = *(undefined8 *)(lVar5 + 0x1c0);
                  *(undefined8 **)(lVar5 + 0x1c0) = puVar6;
                  *puVar6 = uVar9;
                }
                else {
                  uVar9 = *(undefined8 *)(lVar5 + 0x1d0);
                  *(undefined8 **)(lVar5 + 0x1d0) = puVar6;
                  *puVar6 = uVar9;
                }
              }
              else {
LAB_010d23bc:
                if (sqlite3Config != 0) {
                  iVar3 = (*DAT_01118580)(puVar6);
                  sqlite3Stat = sqlite3Stat - iVar3;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar6);
              }
            }
            else {
              measureAllocationSize();
            }
          }
        }
        else {
          iVar3 = (int)plVar12[0x13];
          if (iVar3 < *(int *)((long)plVar12 + 0x9c)) {
            puVar8 = (undefined4 *)(plVar12[0x12] + (long)iVar3 * 0x18);
            *(int *)(plVar12 + 0x13) = iVar3 + 1;
            *puVar8 = 0xa3;
            puVar8[1] = uVar1;
            puVar8[2] = uVar7;
            puVar8[3] = 0;
            *(undefined8 *)(puVar8 + 4) = 0;
          }
          else {
            growOp3(plVar12,0xa3,uVar1,uVar7,0);
          }
          lVar5 = *plVar12;
          puVar6 = *(undefined8 **)(lVar13 + 0x50);
          if (*(char *)(lVar5 + 99) == '\0') {
            lVar5 = plVar12[0x12] + (long)(int)plVar12[0x13] * 0x18;
            *(undefined1 *)(lVar5 + -0x17) = 0xf8;
            *(undefined8 **)(lVar5 + -8) = puVar6;
          }
          else if ((*(byte *)((long)puVar6 + 4) >> 4 & 1) != 0) {
            if (*(long *)(lVar5 + 0x2f8) == 0) {
              if (puVar6 < *(undefined8 **)(lVar5 + 0x1e8)) {
                if (puVar6 < *(undefined8 **)(lVar5 + 0x1d8)) {
                  if (puVar6 < *(undefined8 **)(lVar5 + 0x1e0)) goto LAB_010d233c;
                  uVar9 = *(undefined8 *)(lVar5 + 0x1c0);
                  *(undefined8 **)(lVar5 + 0x1c0) = puVar6;
                  *puVar6 = uVar9;
                }
                else {
                  uVar9 = *(undefined8 *)(lVar5 + 0x1d0);
                  *(undefined8 **)(lVar5 + 0x1d0) = puVar6;
                  *puVar6 = uVar9;
                }
              }
              else {
LAB_010d233c:
                if (sqlite3Config != 0) {
                  iVar3 = (*DAT_01118580)(puVar6);
                  sqlite3Stat = sqlite3Stat - iVar3;
                  DAT_0111a540 = DAT_0111a540 + -1;
                }
                (*DAT_01118570)(puVar6);
              }
            }
            else {
              measureAllocationSize();
            }
          }
          iVar3 = (int)plVar12[0x13];
          uVar7 = *(undefined4 *)(lVar13 + 0x5c);
          uVar1 = *(undefined4 *)(lVar13 + 0x60);
          if (iVar3 < *(int *)((long)plVar12 + 0x9c)) {
            puVar8 = (undefined4 *)(plVar12[0x12] + (long)iVar3 * 0x18);
            *(int *)(plVar12 + 0x13) = iVar3 + 1;
            *puVar8 = 0x4e;
            puVar8[1] = uVar7;
            puVar8[2] = uVar1;
            puVar8[3] = 0;
            *(undefined8 *)(puVar8 + 4) = 0;
          }
          else {
            growOp3(plVar12,0x4e,uVar7,uVar1,0);
          }
          iVar3 = (int)plVar12[0x13];
          uVar7 = *(undefined4 *)(lVar13 + 0x5c);
          if (iVar3 < *(int *)((long)plVar12 + 0x9c)) {
            puVar6 = (undefined8 *)(plVar12[0x12] + (long)iVar3 * 0x18);
            *(int *)(plVar12 + 0x13) = iVar3 + 1;
            *puVar6 = 0x49;
            *(undefined4 *)(puVar6 + 1) = uVar7;
            *(undefined4 *)((long)puVar6 + 0xc) = 0;
            puVar6[2] = 0;
          }
          else {
            growOp3(plVar12,0x49,0,uVar7,0);
          }
        }
      }
      lVar13 = *(long *)(lVar13 + 0x40);
    } while (lVar13 != 0);
  }
  return;
}

