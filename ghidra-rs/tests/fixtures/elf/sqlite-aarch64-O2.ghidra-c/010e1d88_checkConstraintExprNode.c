
undefined8 checkConstraintExprNode(long param_1,char *param_2)

{
  ushort uVar1;
  
  if (*param_2 == -0x5a) {
    if ((long)*(short *)(param_2 + 0x30) < 0) {
      uVar1 = 2;
    }
    else {
      if (*(int *)(*(long *)(param_1 + 0x28) + (long)*(short *)(param_2 + 0x30) * 4) < 0) {
        return 0;
      }
      uVar1 = 1;
    }
    *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | uVar1;
  }
  return 0;
}

