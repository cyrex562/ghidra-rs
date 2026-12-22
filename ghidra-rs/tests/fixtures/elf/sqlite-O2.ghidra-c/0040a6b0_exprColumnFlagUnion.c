
undefined8 exprColumnFlagUnion(long param_1,char *param_2)

{
  if ((*param_2 == -0x5a) && (-1 < *(short *)(param_2 + 0x30))) {
    *(ushort *)(param_1 + 0x24) =
         *(ushort *)(param_1 + 0x24) |
         *(ushort *)
          ((long)*(short *)(param_2 + 0x30) * 0x10 + *(long *)(*(long *)(param_1 + 0x28) + 8) + 0xe)
    ;
    return 0;
  }
  return 0;
}

