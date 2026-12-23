
undefined8 sqlite3VdbeMemClearAndResize(long param_1,int param_2)

{
  undefined8 uVar1;
  
  if (*(int *)(param_1 + 0x20) < param_2) {
    uVar1 = sqlite3VdbeMemGrow(param_1,param_2,0);
    return uVar1;
  }
  *(undefined8 *)(param_1 + 0x10) = *(undefined8 *)(param_1 + 0x18);
  *(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) & 0x2d;
  return 0;
}

