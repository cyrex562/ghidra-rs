
undefined8 vdbeMemAddTerminator(long param_1)

{
  undefined8 uVar1;
  
  uVar1 = sqlite3VdbeMemGrow(param_1,*(int *)(param_1 + 0xc) + 3,1);
  if ((int)uVar1 == 0) {
    *(undefined1 *)(*(long *)(param_1 + 0x10) + (long)*(int *)(param_1 + 0xc)) = 0;
    *(undefined1 *)(*(long *)(param_1 + 0x10) + 1 + (long)*(int *)(param_1 + 0xc)) = 0;
    *(undefined1 *)(*(long *)(param_1 + 0x10) + 2 + (long)*(int *)(param_1 + 0xc)) = 0;
    *(ushort *)(param_1 + 8) = *(ushort *)(param_1 + 8) | 0x200;
    return uVar1;
  }
  return 7;
}

