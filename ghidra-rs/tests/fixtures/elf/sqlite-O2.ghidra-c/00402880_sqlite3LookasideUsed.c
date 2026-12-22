
int sqlite3LookasideUsed(long param_1,int *param_2)

{
  undefined8 *puVar1;
  long *plVar2;
  int iVar3;
  int iVar4;
  int iVar5;
  
  iVar4 = 0;
  for (puVar1 = *(undefined8 **)(param_1 + 0x1b8); puVar1 != (undefined8 *)0x0;
      puVar1 = (undefined8 *)*puVar1) {
    iVar4 = iVar4 + 1;
  }
  iVar5 = 0;
  for (puVar1 = *(undefined8 **)(param_1 + 0x1c0); puVar1 != (undefined8 *)0x0;
      puVar1 = (undefined8 *)*puVar1) {
    iVar5 = iVar5 + 1;
  }
  plVar2 = *(long **)(param_1 + 0x1c8);
  if (plVar2 != (long *)0x0) {
    iVar3 = 0;
    do {
      plVar2 = (long *)*plVar2;
      iVar3 = iVar3 + 1;
    } while (plVar2 != (long *)0x0);
    iVar4 = iVar4 + iVar3;
  }
  iVar3 = 0;
  for (puVar1 = *(undefined8 **)(param_1 + 0x1d0); puVar1 != (undefined8 *)0x0;
      puVar1 = (undefined8 *)*puVar1) {
    iVar3 = iVar3 + 1;
  }
  if (param_2 != (int *)0x0) {
    *param_2 = *(int *)(param_1 + 0x1a4) - iVar4;
  }
  return ((*(int *)(param_1 + 0x1a4) - iVar5) - iVar4) - iVar3;
}

