
uint reg_unpack(uint param_1)

{
  return (param_1 & 0xffff00) << 8 | param_1 & 0xff;
}

