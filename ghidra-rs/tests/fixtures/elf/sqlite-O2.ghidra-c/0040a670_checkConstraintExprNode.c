
undefined8 checkConstraintExprNode(long param_1,char *param_2)

{
  if (*param_2 == -0x5a) {
    if (*(short *)(param_2 + 0x30) < 0) {
      *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | 2;
      return 0;
    }
    if (-1 < *(int *)(*(long *)(param_1 + 0x28) + (long)*(short *)(param_2 + 0x30) * 4)) {
      *(ushort *)(param_1 + 0x24) = *(ushort *)(param_1 + 0x24) | 1;
      return 0;
    }
  }
  return 0;
}

