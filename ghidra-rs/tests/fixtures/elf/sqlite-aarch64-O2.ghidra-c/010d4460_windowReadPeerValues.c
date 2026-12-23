
void windowReadPeerValues(long *param_1,undefined4 param_2,int param_3)

{
  int iVar1;
  int iVar2;
  undefined4 *puVar3;
  long lVar4;
  int *piVar5;
  int iVar6;
  long lVar7;
  
  lVar7 = param_1[1];
  piVar5 = *(int **)(lVar7 + 0x18);
  if (piVar5 != (int *)0x0) {
    param_1 = (long *)*param_1;
    lVar4 = param_1[2];
    if (lVar4 == 0) {
      if ((param_1[0x14] == 0) && ((*(byte *)(*param_1 + 0x5c) >> 3 & 1) == 0)) {
        *(undefined1 *)((long)param_1 + 0x23) = 1;
      }
      lVar4 = sqlite3VdbeCreate();
    }
    iVar2 = 0;
    if (*(int **)(lVar7 + 0x10) != (int *)0x0) {
      iVar2 = **(int **)(lVar7 + 0x10);
    }
    if (0 < *piVar5) {
      iVar6 = 0;
      iVar2 = iVar2 + *(int *)(lVar7 + 0x78);
      do {
        iVar1 = *(int *)(lVar4 + 0x98);
        if (iVar1 < *(int *)(lVar4 + 0x9c)) {
          puVar3 = (undefined4 *)(*(long *)(lVar4 + 0x90) + (long)iVar1 * 0x18);
          *(int *)(lVar4 + 0x98) = iVar1 + 1;
          *puVar3 = 0x5c;
          puVar3[1] = param_2;
          puVar3[2] = iVar2 + iVar6;
          puVar3[3] = param_3 + iVar6;
          *(undefined8 *)(puVar3 + 4) = 0;
        }
        else {
          growOp3(lVar4,0x5c,param_2,iVar2 + iVar6,param_3 + iVar6);
        }
        iVar6 = iVar6 + 1;
      } while (iVar6 < *piVar5);
    }
  }
  return;
}

