
int * FUN_140074710(ulonglong *param_1,longlong param_2)

{
  byte bVar1;
  byte bVar2;
  ushort uVar3;
  byte *pbVar4;
  ulonglong uVar5;
  longlong lVar6;
  int iVar7;
  int *piVar8;
  undefined8 *puVar9;
  ulonglong uVar10;
  ulonglong uVar11;
  ushort uVar12;
  
  if ((int)param_1[6] == 0) {
    uVar12 = *(ushort *)(param_2 + 0x5e);
    uVar3 = *(ushort *)(param_2 + 0x60);
    uVar11 = (ulonglong)uVar3;
    bVar1 = *(byte *)(param_2 + 100);
    uVar10 = *param_1;
    piVar8 = (int *)FUN_14001cfd0(uVar10,uVar11 * 9 + 0x20);
    if ((bVar1 & 8) == 0) {
      uVar12 = uVar3;
    }
    if (piVar8 == (int *)0x0) {
      if ((*(char *)(uVar10 + 99) == '\0') && (*(char *)(uVar10 + 100) == '\0')) {
        *(undefined1 *)(uVar10 + 99) = 1;
        if (0 < *(int *)(uVar10 + 0xe4)) {
          *(undefined4 *)(uVar10 + 0x198) = 1;
        }
        *(int *)(uVar10 + 0x1a0) = *(int *)(uVar10 + 0x1a0) + 1;
        *(undefined2 *)(uVar10 + 0x1a4) = 0;
        if (*(longlong *)(uVar10 + 0x160) != 0) {
          *(undefined4 *)(*(longlong *)(uVar10 + 0x160) + 0x18) = 7;
        }
      }
    }
    else {
      *(int **)(piVar8 + 6) = piVar8 + uVar11 * 2 + 8;
      *(ushort *)((longlong)piVar8 + 6) = uVar12;
      *(ushort *)(piVar8 + 2) = uVar3;
      *(undefined1 *)(piVar8 + 1) = *(undefined1 *)(uVar10 + 0x60);
      *(ulonglong *)(piVar8 + 4) = uVar10;
      *piVar8 = 1;
      FUN_1400d1de0((undefined1 (*) [16])(piVar8 + 10),0,uVar11 * 9 - 8);
      if (uVar3 != 0) {
        uVar10 = 0;
        do {
          pbVar4 = *(byte **)(*(longlong *)(param_2 + 0x40) + uVar10 * 8);
          if (pbVar4 == (byte *)"BINARY") {
            puVar9 = (undefined8 *)0x0;
          }
          else {
            uVar5 = *param_1;
            bVar1 = *(byte *)(uVar5 + 0x60);
            bVar2 = *(byte *)(uVar5 + 0xc5);
            puVar9 = (undefined8 *)FUN_14004dff0(uVar5,(ulonglong)bVar1,pbVar4,(uint)bVar2);
            if ((bVar2 == 0) && ((puVar9 == (undefined8 *)0x0 || (puVar9[3] == 0)))) {
              puVar9 = FUN_1400561a0(param_1,(ulonglong)bVar1,puVar9,pbVar4);
            }
          }
          *(undefined8 **)(piVar8 + uVar10 * 2 + 8) = puVar9;
          *(undefined1 *)(*(longlong *)(piVar8 + 6) + uVar10) =
               *(undefined1 *)(*(longlong *)(param_2 + 0x38) + uVar10);
          uVar10 = uVar10 + 1;
        } while (uVar11 != uVar10);
      }
      if ((int)param_1[6] == 0) {
        return piVar8;
      }
      if ((*(uint *)(param_2 + 100) & 0x100) == 0) {
        *(uint *)(param_2 + 100) = *(uint *)(param_2 + 100) | 0x100;
        *(undefined4 *)(param_1 + 3) = 0x201;
      }
      *piVar8 = *piVar8 + -1;
      if (*piVar8 == 0) {
        lVar6 = *(longlong *)(piVar8 + 4);
        if (lVar6 != 0) {
          if (*(longlong *)(lVar6 + 0x300) != 0) {
            FUN_14001cf80(lVar6,(ulonglong)piVar8);
            return (int *)0x0;
          }
          if (piVar8 < *(int **)(lVar6 + 0x1f0)) {
            if (*(int **)(lVar6 + 0x1e0) <= piVar8) {
              *(undefined8 *)piVar8 = *(undefined8 *)(lVar6 + 0x1d8);
              *(int **)(lVar6 + 0x1d8) = piVar8;
              return (int *)0x0;
            }
            if (*(int **)(lVar6 + 0x1e8) <= piVar8) {
              *(undefined8 *)piVar8 = *(undefined8 *)(lVar6 + 0x1c8);
              *(int **)(lVar6 + 0x1c8) = piVar8;
              return (int *)0x0;
            }
          }
        }
        if (DAT_14011ca28 != 0) {
          iVar7 = (*DAT_14011ca60)(piVar8);
          DAT_14011e7a0 = DAT_14011e7a0 - iVar7;
          DAT_14011e7e8 = DAT_14011e7e8 + -1;
        }
        (*DAT_14011ca50)(piVar8);
      }
    }
  }
  return (int *)0x0;
}

