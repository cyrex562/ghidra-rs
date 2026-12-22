
void sqlite3_result_zeroblob(long *param_1,int param_2)

{
  int *piVar1;
  
  piVar1 = (int *)*param_1;
  if (((*(byte *)((long)piVar1 + 9) & 0x24) != 0) || (piVar1[8] != 0)) {
    vdbeMemClear(piVar1);
  }
  piVar1[3] = 0;
  *(undefined2 *)(piVar1 + 2) = 0x4010;
  if (param_2 < 0) {
    param_2 = 0;
  }
  *(undefined1 *)((long)piVar1 + 10) = 1;
  piVar1[4] = 0;
  piVar1[5] = 0;
  *piVar1 = param_2;
  return;
}

