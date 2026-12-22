
int * vdbeMergeEngineNew(int param_1)

{
  int iVar1;
  int *piVar2;
  ulong uVar3;
  int iVar4;
  undefined8 *puVar5;
  byte bVar6;
  
  bVar6 = 0;
  if (param_1 < 3) {
    uVar3 = 200;
    iVar4 = 2;
  }
  else {
    iVar4 = 2;
    do {
      iVar1 = iVar4;
      iVar4 = iVar1 * 2;
    } while (iVar4 < param_1);
    uVar3 = (ulong)(iVar1 * 0xa8 + 0x20);
  }
  if ((DAT_004d92f0 != (code *)0x0) && (iVar1 = (*DAT_004d92f0)(100), iVar1 != 0)) {
    return (int *)0x0;
  }
  piVar2 = (int *)sqlite3Malloc((long)(int)uVar3);
  if (piVar2 != (int *)0x0) {
    piVar2[0] = 0;
    piVar2[1] = 0;
    *(undefined8 *)((long)piVar2 + (uVar3 - 8)) = 0;
    puVar5 = (undefined8 *)((ulong)(piVar2 + 2) & 0xfffffffffffffff8);
    for (uVar3 = (ulong)((uint)((int)uVar3 +
                               ((int)piVar2 -
                               (int)(undefined8 *)((ulong)(piVar2 + 2) & 0xfffffffffffffff8))) >> 3)
        ; uVar3 != 0; uVar3 = uVar3 - 1) {
      *puVar5 = 0;
      puVar5 = puVar5 + (ulong)bVar6 * -2 + 1;
    }
    *piVar2 = iVar4;
    *(int **)(piVar2 + 6) = piVar2 + 8;
    piVar2[2] = 0;
    piVar2[3] = 0;
    *(int **)(piVar2 + 4) = piVar2 + 8 + (long)iVar4 * 0x14;
  }
  return piVar2;
}

