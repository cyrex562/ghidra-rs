
char selectWindowRewriteExprCb(undefined8 *param_1,byte *param_2)

{
  byte bVar1;
  uint uVar2;
  long *plVar3;
  long *plVar4;
  char cVar5;
  int iVar6;
  int *piVar7;
  char *pcVar8;
  long lVar9;
  int iVar10;
  
  plVar3 = (long *)param_1[5];
  bVar1 = *param_2;
  if (plVar3[4] == 0) {
    if (bVar1 < 0xa8) {
      if (bVar1 < 0xa6) goto LAB_0043f8a9;
    }
    else {
      if (bVar1 != 0xab) {
        return '\0';
      }
      if ((param_2[7] & 1) == 0) {
        return '\0';
      }
      lVar9 = *plVar3;
      if (lVar9 != 0) {
        do {
          if (*(long *)(param_2 + 0x40) == lVar9) {
            return '\x01';
          }
          lVar9 = *(long *)(lVar9 + 0x40);
        } while (lVar9 != 0);
      }
    }
LAB_0043f7ab:
    plVar4 = (long *)*param_1;
    lVar9 = *plVar4;
    cVar5 = '\x02';
    if (*(char *)(lVar9 + 99) == '\0') {
      piVar7 = (int *)plVar3[2];
      if ((piVar7 != (int *)0x0) && (0 < *piVar7)) {
        iVar10 = 0;
        do {
          if (*(long *)(piVar7 + (long)iVar10 * 6 + 2) != 0) {
            iVar6 = sqlite3ExprCompare_part_0
                              (0,*(long *)(piVar7 + (long)iVar10 * 6 + 2),param_2,0xffffffff);
            if (iVar6 == 0) {
              if (plVar3[2] == 0) goto LAB_0043f95d;
              uVar2 = *(uint *)(param_2 + 4);
              lVar9 = *plVar4;
              *(uint *)(param_2 + 4) = uVar2 | 0x8000000;
              sqlite3ExprDeleteNN(lVar9,param_2);
              *param_2 = 0xa6;
              *(undefined1 (*) [16])(param_2 + 0x31) = (undefined1  [16])0x0;
              param_2[0x40] = 0;
              param_2[0x41] = 0;
              param_2[0x42] = 0;
              param_2[0x43] = 0;
              param_2[0x44] = 0;
              param_2[0x45] = 0;
              param_2[0x46] = 0;
              param_2[0x47] = 0;
              *(undefined1 (*) [16])(param_2 + 1) = (undefined1  [16])0x0;
              *(undefined1 (*) [16])(param_2 + 0x11) = (undefined1  [16])0x0;
              *(undefined1 (*) [16])(param_2 + 0x21) = (undefined1  [16])0x0;
              goto LAB_0043f942;
            }
            piVar7 = (int *)plVar3[2];
          }
          iVar10 = iVar10 + 1;
        } while (iVar10 < *piVar7);
        lVar9 = *plVar4;
      }
      pcVar8 = (char *)exprDup(lVar9,param_2,0,0);
      if ((pcVar8 != (char *)0x0) && (*pcVar8 == -0x59)) {
        *pcVar8 = -0x55;
      }
      lVar9 = sqlite3ExprListAppend(plVar4,plVar3[2],pcVar8);
      plVar3[2] = lVar9;
      if (lVar9 != 0) {
        uVar2 = *(uint *)(param_2 + 4);
        lVar9 = *plVar4;
        *(uint *)(param_2 + 4) = uVar2 | 0x8000000;
        sqlite3ExprDeleteNN(lVar9,param_2);
        *param_2 = 0xa6;
        *(undefined1 (*) [16])(param_2 + 0x31) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(param_2 + 1) = (undefined1  [16])0x0;
        param_2[0x40] = 0;
        param_2[0x41] = 0;
        param_2[0x42] = 0;
        param_2[0x43] = 0;
        param_2[0x44] = 0;
        param_2[0x45] = 0;
        param_2[0x46] = 0;
        param_2[0x47] = 0;
        *(undefined1 (*) [16])(param_2 + 0x11) = (undefined1  [16])0x0;
        *(undefined1 (*) [16])(param_2 + 0x21) = (undefined1  [16])0x0;
        iVar10 = *(int *)plVar3[2] + -1;
LAB_0043f942:
        lVar9 = *plVar3;
        *(short *)(param_2 + 0x30) = (short)iVar10;
        *(undefined4 *)(param_2 + 0x2c) = *(undefined4 *)(lVar9 + 0x58);
        lVar9 = plVar3[3];
        *(uint *)(param_2 + 4) = uVar2 & 0x100;
        *(long *)(param_2 + 0x40) = lVar9;
      }
LAB_0043f95d:
      return (*(char *)(*plVar4 + 99) != '\0') * '\x02';
    }
  }
  else {
    if (bVar1 != 0xa6) {
      return '\0';
    }
    iVar10 = *(int *)plVar3[1];
    if (iVar10 < 1) {
      iVar6 = 0;
LAB_0043f7a3:
      if (iVar10 != iVar6) goto LAB_0043f7ab;
    }
    else {
      piVar7 = (int *)plVar3[1] + 0x12;
      iVar6 = 0;
      do {
        if (*(int *)(param_2 + 0x2c) == *piVar7) goto LAB_0043f7a3;
        iVar6 = iVar6 + 1;
        piVar7 = piVar7 + 0x1c;
      } while (iVar10 != iVar6);
    }
LAB_0043f8a9:
    cVar5 = '\0';
  }
  return cVar5;
}

