
uint reg_unpack(uint param_1)

{
  return param_1 & 0xff | (param_1 >> 8) << 0x10;
}

