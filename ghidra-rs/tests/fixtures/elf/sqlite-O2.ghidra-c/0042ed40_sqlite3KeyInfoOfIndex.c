
int * sqlite3KeyInfoOfIndex(undefined8 *param_1,long param_2)

{
  ushort uVar1;
  int *piVar2;
  undefined8 uVar3;
  long lVar4;
  
  if (*(int *)(param_1 + 6) == 0) {
    uVar1 = *(ushort *)(param_2 + 0x60);
    if ((*(byte *)(param_2 + 99) & 8) == 0) {
      piVar2 = (int *)sqlite3KeyInfoAlloc(*param_1,uVar1,0);
    }
    else {
      piVar2 = (int *)sqlite3KeyInfoAlloc(*param_1,*(ushort *)(param_2 + 0x5e),
                                          (uint)uVar1 - (uint)*(ushort *)(param_2 + 0x5e));
    }
    if (piVar2 != (int *)0x0) {
      lVar4 = 0;
      if (uVar1 != 0) {
        do {
          uVar3 = 0;
          if (*(char **)(*(long *)(param_2 + 0x40) + lVar4 * 8) != "BINARY") {
            uVar3 = sqlite3LocateCollSeq(param_1);
          }
          *(undefined8 *)(piVar2 + lVar4 * 2 + 8) = uVar3;
          *(undefined1 *)(*(long *)(piVar2 + 6) + lVar4) =
               *(undefined1 *)(*(long *)(param_2 + 0x38) + lVar4);
          lVar4 = lVar4 + 1;
        } while ((int)lVar4 < (int)(uint)uVar1);
      }
      if (*(int *)(param_1 + 6) == 0) {
        return piVar2;
      }
      if ((*(byte *)(param_2 + 100) & 1) == 0) {
        *(byte *)(param_2 + 100) = *(byte *)(param_2 + 100) | 1;
        *(undefined4 *)(param_1 + 3) = 0x201;
      }
      *piVar2 = *piVar2 + -1;
      if (*piVar2 == 0) {
        sqlite3DbFreeNN(*(undefined8 *)(piVar2 + 4),piVar2);
        return (int *)0x0;
      }
    }
  }
  return (int *)0x0;
}

