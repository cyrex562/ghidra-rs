
short FUN_00401280(ushort param_1,ushort param_2,short param_3)

{
  return (param_1 & 1 | (param_2 & 7) << 1) + param_3 * 0x10;
}

