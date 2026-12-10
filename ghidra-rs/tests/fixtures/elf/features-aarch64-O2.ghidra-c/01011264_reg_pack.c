
uint reg_pack(undefined8 param_1)

{
  return (uint)param_1 & 0xff | ((uint)((ulong)param_1 >> 0x10) & 0xffff) << 8;
}

