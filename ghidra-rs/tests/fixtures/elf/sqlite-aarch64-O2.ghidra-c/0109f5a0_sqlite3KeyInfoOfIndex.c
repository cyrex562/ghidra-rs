
int * sqlite3KeyInfoOfIndex(long *param_1,long param_2)

{
  undefined1 uVar1;
  char cVar2;
  ushort uVar3;
  ushort uVar4;
  ushort uVar5;
  int iVar6;
  int *piVar7;
  long lVar8;
  undefined8 uVar9;
  long lVar10;
  char *pcVar11;
  ulong uVar12;
  ulong uVar13;
  
  if ((int)param_1[6] == 0) {
    uVar3 = *(ushort *)(param_2 + 0x60);
    uVar12 = (ulong)uVar3;
    lVar10 = *param_1;
    uVar4 = *(ushort *)(param_2 + 0x5e);
    uVar5 = *(ushort *)(param_2 + 99);
    piVar7 = (int *)sqlite3DbMallocRawNN(lVar10,uVar12 * 9 + 0x20);
    if ((uVar5 >> 3 & 1) == 0) {
      uVar4 = uVar3;
    }
    if (piVar7 == (int *)0x0) {
      if ((*(char *)(lVar10 + 99) == '\0') && (*(char *)(lVar10 + 100) == '\0')) {
        *(undefined1 *)(lVar10 + 99) = 1;
        if (0 < *(int *)(lVar10 + 0xdc)) {
          *(undefined4 *)(lVar10 + 400) = 1;
        }
        *(undefined2 *)(lVar10 + 0x19c) = 0;
        *(int *)(lVar10 + 0x198) = *(int *)(lVar10 + 0x198) + 1;
        if (*(long *)(lVar10 + 0x158) != 0) {
          *(undefined4 *)(*(long *)(lVar10 + 0x158) + 0x18) = 7;
          return (int *)0x0;
        }
      }
    }
    else {
      uVar1 = *(undefined1 *)(lVar10 + 0x60);
      *(ushort *)((long)piVar7 + 6) = uVar4;
      *(ushort *)(piVar7 + 2) = uVar3;
      *(long *)(piVar7 + 4) = lVar10;
      *(int **)(piVar7 + 6) = piVar7 + uVar12 * 2 + 8;
      *(undefined1 *)(piVar7 + 1) = uVar1;
      *piVar7 = 1;
      fastMemset((____u8)(piVar7 + 10),0,uVar12 * 9 - 8);
      if (uVar3 != 0) {
        uVar13 = 0;
        do {
          pcVar11 = *(char **)(*(long *)(param_2 + 0x40) + uVar13 * 8);
          if (pcVar11 == "BINARY") {
            lVar10 = 0;
          }
          else {
            lVar10 = *param_1;
            uVar1 = *(undefined1 *)(lVar10 + 0x60);
            cVar2 = *(char *)(lVar10 + 0xc5);
            lVar10 = sqlite3FindCollSeq(lVar10,uVar1,pcVar11,cVar2);
            if ((cVar2 == '\0') && ((lVar10 == 0 || (*(long *)(lVar10 + 0x18) == 0)))) {
              lVar10 = sqlite3GetCollSeq(param_1,uVar1,lVar10,pcVar11);
            }
          }
          lVar8 = *(long *)(param_2 + 0x38);
          *(long *)(piVar7 + uVar13 * 2 + 8) = lVar10;
          *(undefined1 *)(*(long *)(piVar7 + 6) + uVar13) = *(undefined1 *)(lVar8 + uVar13);
          uVar13 = uVar13 + 1;
        } while (uVar12 != uVar13);
      }
      if ((int)param_1[6] == 0) {
        return piVar7;
      }
      if ((*(ushort *)(param_2 + 99) >> 8 & 1) == 0) {
        *(ushort *)(param_2 + 99) = *(ushort *)(param_2 + 99) | 0x100;
        *(undefined4 *)(param_1 + 3) = 0x201;
      }
      iVar6 = *piVar7;
      *piVar7 = iVar6 + -1;
      if (iVar6 + -1 == 0) {
        lVar10 = *(long *)(piVar7 + 4);
        if (lVar10 != 0) {
          if (*(long *)(lVar10 + 0x2f8) != 0) {
            measureAllocationSize(lVar10,piVar7);
            return (int *)0x0;
          }
          if (piVar7 < *(int **)(lVar10 + 0x1e8)) {
            if (*(int **)(lVar10 + 0x1d8) <= piVar7) {
              uVar9 = *(undefined8 *)(lVar10 + 0x1d0);
              *(int **)(lVar10 + 0x1d0) = piVar7;
              *(undefined8 *)piVar7 = uVar9;
              return (int *)0x0;
            }
            if (*(int **)(lVar10 + 0x1e0) <= piVar7) {
              uVar9 = *(undefined8 *)(lVar10 + 0x1c0);
              *(int **)(lVar10 + 0x1c0) = piVar7;
              *(undefined8 *)piVar7 = uVar9;
              return (int *)0x0;
            }
          }
        }
        if (sqlite3Config != 0) {
          iVar6 = (*DAT_01118580)(piVar7);
          sqlite3Stat = sqlite3Stat - iVar6;
          DAT_0111a540 = DAT_0111a540 + -1;
        }
        (*DAT_01118570)(piVar7);
      }
    }
  }
  return (int *)0x0;
}

