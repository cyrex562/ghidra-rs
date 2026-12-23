
undefined8 exprColumnFlagUnion(long param_1,char *param_2)

{
  if ((*param_2 == -0x5a) && (-1 < (long)*(short *)(param_2 + 0x30))) {
    *(ushort *)(param_1 + 0x24) =
         *(ushort *)(param_1 + 0x24) |
         *(ushort *)
          (*(long *)(*(long *)(param_1 + 0x28) + 8) + (long)*(short *)(param_2 + 0x30) * 0x10 + 0xe)
    ;
  }
  return 0;
}

