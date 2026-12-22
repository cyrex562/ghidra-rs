
undefined8 sqlite3_result_zeroblob64(long *param_1,ulong param_2)

{
  int *piVar1;
  int iVar2;
  
  piVar1 = (int *)*param_1;
  if ((ulong)(long)*(int *)(*(long *)(piVar1 + 10) + 0x88) < param_2) {
    return 0x12;
  }
  if (((*(byte *)((long)piVar1 + 9) & 0x24) != 0) || (piVar1[8] != 0)) {
    vdbeMemClear(piVar1);
  }
  piVar1[3] = 0;
  *(undefined2 *)(piVar1 + 2) = 0x4010;
  iVar2 = (int)param_2;
  if (iVar2 < 0) {
    iVar2 = 0;
  }
  *(undefined1 *)((long)piVar1 + 10) = 1;
  piVar1[4] = 0;
  piVar1[5] = 0;
  *piVar1 = iVar2;
  return 0;
}

