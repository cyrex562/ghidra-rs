
int vdbeCloseStatement(long *param_1,int param_2)

{
  long *plVar1;
  int iVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  uint uVar6;
  code *pcVar7;
  long *plVar8;
  long lVar9;
  long lVar10;
  long lVar11;
  
  lVar9 = *param_1;
  iVar2 = (int)param_1[9];
  iVar5 = *(int *)(lVar9 + 0x28);
  if (iVar5 < 1) {
    iVar5 = *(int *)(lVar9 + 0x2e4);
    *(undefined4 *)(param_1 + 9) = 0;
    *(int *)(lVar9 + 0x2e4) = iVar5 + -1;
  }
  else {
    lVar10 = 0;
    iVar4 = 0;
    lVar11 = 8;
    do {
      plVar8 = *(long **)(*(long *)(lVar9 + 0x20) + lVar11);
      if (plVar8 != (long *)0x0) {
        if ((param_2 != 2) || (iVar3 = sqlite3BtreeSavepoint(plVar8,2,iVar2 + -1), iVar3 == 0)) {
          if ((char)plVar8[2] == '\x02') {
            plVar1 = (long *)plVar8[1];
            plVar1[1] = *plVar8;
            iVar3 = sqlite3PagerSavepoint(*plVar1,1,iVar2 + -1);
            if (iVar3 == 0) {
              if ((iVar2 < 1) && ((*(ushort *)(plVar1 + 5) >> 4 & 1) != 0)) {
                *(undefined4 *)(plVar1 + 8) = 0;
              }
              iVar3 = newDatabase(plVar1);
              uVar6 = *(uint *)(*(long *)(plVar1[3] + 0x50) + 0x1c);
              uVar6 = (uVar6 & 0xff00ff00) >> 8 | (uVar6 & 0xff00ff) << 8;
              uVar6 = uVar6 >> 0x10 | uVar6 << 0x10;
              if (uVar6 == 0) {
                uVar6 = *(uint *)(*plVar1 + 0x20);
              }
              *(uint *)(plVar1 + 8) = uVar6;
            }
          }
          else {
            iVar3 = 0;
          }
        }
        iVar5 = *(int *)(lVar9 + 0x28);
        if (iVar4 != 0) {
          iVar3 = iVar4;
        }
        iVar4 = iVar3;
      }
      lVar10 = lVar10 + 1;
      lVar11 = lVar11 + 0x20;
    } while (lVar10 < iVar5);
    iVar5 = *(int *)(lVar9 + 0x2e4);
    *(undefined4 *)(param_1 + 9) = 0;
    *(int *)(lVar9 + 0x2e4) = iVar5 + -1;
    if (iVar4 != 0) goto joined_r0x01061ab0;
  }
  if ((param_2 == 2) && (*(long *)(lVar9 + 0x238) != 0)) {
    lVar10 = 0;
    do {
      while( true ) {
        if (*(int *)(lVar9 + 0x214) <= lVar10) goto LAB_010619d4;
        lVar11 = *(long *)(*(long *)(lVar9 + 0x238) + lVar10 * 8);
        if ((*(long *)(lVar11 + 0x10) != 0) && (1 < *(int *)**(undefined8 **)(lVar11 + 8))) break;
        lVar10 = lVar10 + 1;
      }
      pcVar7 = *(code **)((int *)**(undefined8 **)(lVar11 + 8) + 0x2c);
      *(int *)(lVar11 + 0x18) = *(int *)(lVar11 + 0x18) + 1;
      if ((pcVar7 == (code *)0x0) || (*(int *)(lVar11 + 0x20) < iVar2)) {
        iVar4 = 0;
      }
      else {
        iVar4 = (*pcVar7)(*(long *)(lVar11 + 0x10),iVar2 + -1);
      }
      sqlite3VtabUnlock(lVar11);
      lVar10 = lVar10 + 1;
    } while (iVar4 == 0);
  }
  else {
LAB_010619d4:
    if (*(long *)(lVar9 + 0x238) == 0) {
      iVar4 = 0;
    }
    else {
      lVar10 = 0;
      do {
        while( true ) {
          if (*(int *)(lVar9 + 0x214) <= lVar10) {
            iVar4 = 0;
            goto joined_r0x01061ab0;
          }
          lVar11 = *(long *)(*(long *)(lVar9 + 0x238) + lVar10 * 8);
          if ((*(long *)(lVar11 + 0x10) != 0) && (1 < *(int *)**(undefined8 **)(lVar11 + 8))) break;
          lVar10 = lVar10 + 1;
        }
        pcVar7 = *(code **)((int *)**(undefined8 **)(lVar11 + 8) + 0x2a);
        *(int *)(lVar11 + 0x18) = *(int *)(lVar11 + 0x18) + 1;
        if ((pcVar7 == (code *)0x0) || (*(int *)(lVar11 + 0x20) < iVar2)) {
          iVar4 = 0;
        }
        else {
          iVar4 = (*pcVar7)(*(long *)(lVar11 + 0x10),iVar2 + -1);
        }
        sqlite3VtabUnlock(lVar11);
        lVar10 = lVar10 + 1;
      } while (iVar4 == 0);
    }
  }
joined_r0x01061ab0:
  if (param_2 == 2) {
    lVar10 = param_1[0xc];
    *(long *)(lVar9 + 0x2f0) = param_1[0xd];
    *(long *)(lVar9 + 0x2e8) = lVar10;
  }
  return iVar4;
}

