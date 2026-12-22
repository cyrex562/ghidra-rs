
void windowReadPeerValues_isra_0(long *param_1,long param_2,undefined4 param_3,int param_4)

{
  int iVar1;
  int iVar2;
  int *piVar3;
  int *piVar4;
  long lVar5;
  long lVar6;
  long lVar7;
  int iVar8;
  int iVar9;
  int iVar10;
  
  piVar3 = *(int **)(param_2 + 0x18);
  if (piVar3 != (int *)0x0) {
    lVar7 = param_1[2];
    if (lVar7 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) & 8) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      lVar7 = sqlite3VdbeCreate();
      iVar10 = *(int *)(param_2 + 0x78);
      piVar4 = *(int **)(param_2 + 0x10);
    }
    else {
      piVar4 = *(int **)(param_2 + 0x10);
      iVar10 = *(int *)(param_2 + 0x78);
    }
    if (piVar4 != (int *)0x0) {
      iVar10 = iVar10 + *piVar4;
    }
    if (0 < *piVar3) {
      iVar8 = 0;
      do {
        while( true ) {
          iVar2 = *(int *)(lVar7 + 0x98);
          lVar6 = (long)iVar2;
          iVar9 = param_4 + iVar8;
          iVar1 = iVar10 + iVar8;
          if (iVar2 < *(int *)(lVar7 + 0x9c)) break;
          iVar8 = iVar8 + 1;
          growOp3(lVar7,0x5c,param_3);
          if (*piVar3 <= iVar8) {
            return;
          }
        }
        iVar8 = iVar8 + 1;
        *(int *)(lVar7 + 0x98) = iVar2 + 1;
        lVar5 = *(long *)(lVar7 + 0x90);
        *(undefined4 *)(lVar5 + 4 + lVar6 * 0x18) = param_3;
        *(int *)(lVar5 + 8 + lVar6 * 0x18) = iVar1;
        *(int *)(lVar5 + 0xc + lVar6 * 0x18) = iVar9;
        *(undefined8 *)(lVar5 + 0x10 + lVar6 * 0x18) = 0;
        *(undefined4 *)(lVar5 + lVar6 * 0x18) = 0x5c;
      } while (iVar8 < *piVar3);
    }
  }
  return;
}

