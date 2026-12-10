
uint reg_unpack(undefined8 param_1)

{
  return (uint)param_1 & 0xff | (int)((ulong)param_1 >> 8) << 0x10;
}

