
void FUN_1400ab590(undefined8 *param_1,int param_2)

{
  undefined4 uVar1;
  undefined4 uVar2;
  longlong *plVar3;
  longlong lVar4;
  undefined4 *puVar5;
  longlong lVar6;
  undefined8 *puVar7;
  int iVar8;
  longlong *plVar9;
  longlong lVar10;
  undefined1 *puVar11;
  undefined4 uVar12;
  longlong lVar13;
  
  plVar3 = (longlong *)*param_1;
  lVar4 = param_1[1];
  plVar9 = (longlong *)plVar3[2];
  if (plVar9 == (longlong *)0x0) {
    if ((plVar3[0x14] == 0) && ((*(byte *)(*plVar3 + 0x5c) & 8) == 0)) {
      *(undefined1 *)((longlong)plVar3 + 0x23) = 1;
    }
    plVar9 = FUN_1400119b0(plVar3);
  }
  if (lVar4 != 0) {
    lVar13 = lVar4;
    do {
      if (((*(int *)(lVar4 + 0x84) == 0) &&
          ((*(byte *)(*(longlong *)(lVar13 + 0x50) + 5) & 0x10) != 0)) &&
         (*(char *)(lVar13 + 0x21) != 'Z')) {
        uVar12 = *(undefined4 *)(lVar13 + 0x60);
        iVar8 = (int)plVar9[0x13];
        lVar10 = (longlong)iVar8;
        if (iVar8 < *(int *)((longlong)plVar9 + 0x9c)) {
          *(int *)(plVar9 + 0x13) = iVar8 + 1;
          lVar6 = plVar9[0x12];
          *(undefined8 *)(lVar6 + lVar10 * 0x18) = 0x49;
          *(undefined4 *)(lVar6 + 8 + lVar10 * 0x18) = uVar12;
          *(undefined4 *)(lVar6 + 0xc + lVar10 * 0x18) = 0;
          *(undefined8 *)(lVar6 + 0x10 + lVar10 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar9,0x49,0,uVar12,0);
        }
        uVar12 = *(undefined4 *)(lVar13 + 100);
        iVar8 = (int)plVar9[0x13];
        lVar10 = (longlong)iVar8;
        if (iVar8 < *(int *)((longlong)plVar9 + 0x9c)) {
          *(int *)(plVar9 + 0x13) = iVar8 + 1;
          lVar6 = plVar9[0x12];
          *(undefined4 *)(lVar6 + lVar10 * 0x18) = 0x22;
          *(undefined4 *)(lVar6 + 4 + lVar10 * 0x18) = uVar12;
          puVar7 = (undefined8 *)(lVar6 + 8 + lVar10 * 0x18);
          *puVar7 = 0;
          puVar7[1] = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar9,0x22,uVar12,0,0);
        }
        uVar12 = *(undefined4 *)(lVar13 + 0x60);
        uVar1 = *(undefined4 *)(lVar13 + 100);
        iVar8 = (int)plVar9[0x13];
        lVar10 = (longlong)iVar8;
        if (iVar8 < *(int *)((longlong)plVar9 + 0x9c)) {
          *(int *)(plVar9 + 0x13) = iVar8 + 1;
          lVar6 = plVar9[0x12];
          *(undefined4 *)(lVar6 + lVar10 * 0x18) = 0x5c;
          *(undefined4 *)(lVar6 + 4 + lVar10 * 0x18) = uVar1;
          *(undefined4 *)(lVar6 + 8 + lVar10 * 0x18) = 0;
          *(undefined4 *)(lVar6 + 0xc + lVar10 * 0x18) = uVar12;
          *(undefined8 *)(lVar6 + 0x10 + lVar10 * 0x18) = 0;
        }
        else {
          FUN_1400535b0((longlong)plVar9,0x5c,uVar1,0,uVar12);
        }
        iVar8 = (int)plVar9[0x13];
        puVar11 = &DAT_14011eb68;
        if (*(char *)(*plVar9 + 99) == '\0') {
          puVar11 = (undefined1 *)
                    ((longlong)(int)((iVar8 < 2 | 0xfffffffe) + iVar8) * 0x18 + plVar9[0x12]);
        }
        *(int *)(puVar11 + 8) = iVar8;
      }
      else if (*(int *)(lVar13 + 0x68) == 0) {
        puVar5 = *(undefined4 **)(*(longlong *)(lVar13 + 0x70) + 0x20);
        if (puVar5 == (undefined4 *)0x0) {
          uVar12 = 0;
        }
        else {
          uVar12 = *puVar5;
        }
        uVar1 = *(undefined4 *)(lVar13 + 0x5c);
        if (param_2 == 0) {
          uVar2 = *(undefined4 *)(lVar13 + 0x60);
          iVar8 = (int)plVar9[0x13];
          lVar10 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar9 + 0x9c)) {
            *(int *)(plVar9 + 0x13) = iVar8 + 1;
            lVar6 = plVar9[0x12];
            *(undefined4 *)(lVar6 + lVar10 * 0x18) = 0xa2;
            *(undefined4 *)(lVar6 + 4 + lVar10 * 0x18) = uVar1;
            *(undefined4 *)(lVar6 + 8 + lVar10 * 0x18) = uVar12;
            *(undefined4 *)(lVar6 + 0xc + lVar10 * 0x18) = uVar2;
            *(undefined8 *)(lVar6 + 0x10 + lVar10 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar9,0xa2,uVar1,uVar12,uVar2);
          }
          puVar7 = *(undefined8 **)(lVar13 + 0x50);
          lVar10 = *plVar9;
          if (*(char *)(lVar10 + 99) == '\0') {
            lVar10 = plVar9[0x12];
            lVar6 = plVar9[0x13];
            *(undefined1 *)(lVar10 + -0x17 + (longlong)(int)lVar6 * 0x18) = 0xf8;
            *(undefined8 **)(lVar10 + -8 + (longlong)(int)lVar6 * 0x18) = puVar7;
          }
          else if ((*(byte *)((longlong)puVar7 + 4) & 0x10) != 0) {
            if (*(longlong *)(lVar10 + 0x300) == 0) {
              if (puVar7 < *(undefined8 **)(lVar10 + 0x1f0)) {
                if (puVar7 < *(undefined8 **)(lVar10 + 0x1e0)) {
                  if (puVar7 < *(undefined8 **)(lVar10 + 0x1e8)) goto LAB_1400aba31;
                  *puVar7 = *(undefined8 *)(lVar10 + 0x1c8);
                  *(undefined8 **)(lVar10 + 0x1c8) = puVar7;
                }
                else {
                  *puVar7 = *(undefined8 *)(lVar10 + 0x1d8);
                  *(undefined8 **)(lVar10 + 0x1d8) = puVar7;
                }
              }
              else {
LAB_1400aba31:
                if (DAT_14011ca28 != 0) {
                  iVar8 = (*DAT_14011ca60)(puVar7);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(puVar7);
              }
            }
            else {
              FUN_14001cf80(lVar10,(ulonglong)puVar7);
            }
          }
        }
        else {
          iVar8 = (int)plVar9[0x13];
          lVar10 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar9 + 0x9c)) {
            *(int *)(plVar9 + 0x13) = iVar8 + 1;
            lVar6 = plVar9[0x12];
            *(undefined4 *)(lVar6 + lVar10 * 0x18) = 0xa3;
            *(undefined4 *)(lVar6 + 4 + lVar10 * 0x18) = uVar1;
            *(undefined4 *)(lVar6 + 8 + lVar10 * 0x18) = uVar12;
            *(undefined4 *)(lVar6 + 0xc + lVar10 * 0x18) = 0;
            *(undefined8 *)(lVar6 + 0x10 + lVar10 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar9,0xa3,uVar1,uVar12,0);
          }
          puVar7 = *(undefined8 **)(lVar13 + 0x50);
          lVar10 = *plVar9;
          if (*(char *)(lVar10 + 99) == '\0') {
            lVar10 = plVar9[0x12];
            lVar6 = plVar9[0x13];
            *(undefined1 *)(lVar10 + -0x17 + (longlong)(int)lVar6 * 0x18) = 0xf8;
            *(undefined8 **)(lVar10 + -8 + (longlong)(int)lVar6 * 0x18) = puVar7;
          }
          else if ((*(byte *)((longlong)puVar7 + 4) & 0x10) != 0) {
            if (*(longlong *)(lVar10 + 0x300) == 0) {
              if (puVar7 < *(undefined8 **)(lVar10 + 0x1f0)) {
                if (puVar7 < *(undefined8 **)(lVar10 + 0x1e0)) {
                  if (puVar7 < *(undefined8 **)(lVar10 + 0x1e8)) goto LAB_1400ab9df;
                  *puVar7 = *(undefined8 *)(lVar10 + 0x1c8);
                  *(undefined8 **)(lVar10 + 0x1c8) = puVar7;
                }
                else {
                  *puVar7 = *(undefined8 *)(lVar10 + 0x1d8);
                  *(undefined8 **)(lVar10 + 0x1d8) = puVar7;
                }
              }
              else {
LAB_1400ab9df:
                if (DAT_14011ca28 != 0) {
                  iVar8 = (*DAT_14011ca60)(puVar7);
                  DAT_14011e7a0 = DAT_14011e7a0 - iVar8;
                  DAT_14011e7e8 = DAT_14011e7e8 + -1;
                }
                (*DAT_14011ca50)(puVar7);
              }
            }
            else {
              FUN_14001cf80(lVar10,(ulonglong)puVar7);
            }
          }
          uVar12 = *(undefined4 *)(lVar13 + 0x5c);
          uVar1 = *(undefined4 *)(lVar13 + 0x60);
          iVar8 = (int)plVar9[0x13];
          lVar10 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar9 + 0x9c)) {
            *(int *)(plVar9 + 0x13) = iVar8 + 1;
            lVar6 = plVar9[0x12];
            *(undefined4 *)(lVar6 + lVar10 * 0x18) = 0x4e;
            *(undefined4 *)(lVar6 + 4 + lVar10 * 0x18) = uVar12;
            *(undefined4 *)(lVar6 + 8 + lVar10 * 0x18) = uVar1;
            *(undefined4 *)(lVar6 + 0xc + lVar10 * 0x18) = 0;
            *(undefined8 *)(lVar6 + 0x10 + lVar10 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar9,0x4e,uVar12,uVar1,0);
          }
          uVar12 = *(undefined4 *)(lVar13 + 0x5c);
          iVar8 = (int)plVar9[0x13];
          lVar10 = (longlong)iVar8;
          if (iVar8 < *(int *)((longlong)plVar9 + 0x9c)) {
            *(int *)(plVar9 + 0x13) = iVar8 + 1;
            lVar6 = plVar9[0x12];
            *(undefined8 *)(lVar6 + lVar10 * 0x18) = 0x49;
            *(undefined4 *)(lVar6 + 8 + lVar10 * 0x18) = uVar12;
            *(undefined4 *)(lVar6 + 0xc + lVar10 * 0x18) = 0;
            *(undefined8 *)(lVar6 + 0x10 + lVar10 * 0x18) = 0;
          }
          else {
            FUN_1400535b0((longlong)plVar9,0x49,0,uVar12,0);
          }
        }
      }
      lVar13 = *(longlong *)(lVar13 + 0x40);
    } while (lVar13 != 0);
  }
  return;
}

