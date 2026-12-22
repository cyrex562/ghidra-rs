
ulong sqlite3_bind_zeroblob(long param_1,int param_2,int param_3)

{
  ulong uVar1;
  int *piVar2;
  
  uVar1 = vdbeUnbind();
  if ((int)uVar1 != 0) {
    return uVar1;
  }
  piVar2 = (int *)(((long)param_2 + -1) * 0x38 + *(long *)(param_1 + 0x88));
  if (((*(byte *)((long)piVar2 + 9) & 0x24) != 0) || (piVar2[8] != 0)) {
    vdbeMemClear(piVar2);
    uVar1 = uVar1 & 0xffffffff;
  }
  piVar2[3] = 0;
  *(undefined2 *)(piVar2 + 2) = 0x4010;
  if (param_3 < 0) {
    param_3 = 0;
  }
  *(undefined1 *)((long)piVar2 + 10) = 1;
  piVar2[4] = 0;
  piVar2[5] = 0;
  *piVar2 = param_3;
  return uVar1;
}

