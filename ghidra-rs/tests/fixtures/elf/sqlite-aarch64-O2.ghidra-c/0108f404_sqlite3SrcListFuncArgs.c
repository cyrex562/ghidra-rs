
void sqlite3SrcListFuncArgs(undefined8 *param_1,int *param_2,long param_3)

{
  int iVar1;
  ushort uVar2;
  
  if (param_2 != (int *)0x0) {
    iVar1 = *param_2;
    uVar2 = *(ushort *)((long)param_2 + (long)iVar1 * 0x70 + -0x2b);
    *(long *)(param_2 + (long)iVar1 * 0x1c + -2) = param_3;
    *(ushort *)((long)param_2 + (long)iVar1 * 0x70 + -0x2b) = uVar2 | 4;
    return;
  }
  if (param_3 == 0) {
    return;
  }
  exprListDeleteNN(*param_1,param_3);
  return;
}

