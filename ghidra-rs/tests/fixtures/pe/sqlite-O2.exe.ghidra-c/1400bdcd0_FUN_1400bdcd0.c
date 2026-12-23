
undefined8 FUN_1400bdcd0(longlong param_1,char *param_2)

{
  if ((*param_2 == -0x5a) && (-1 < (longlong)*(short *)(param_2 + 0x30))) {
    *(ushort *)(param_1 + 0x24) =
         *(ushort *)(param_1 + 0x24) |
         *(ushort *)
          (*(longlong *)(*(longlong *)(param_1 + 0x28) + 8) + 0x12 +
          (longlong)*(short *)(param_2 + 0x30) * 0x18);
  }
  return 0;
}

