
uint reg_pack(uint param_1)

{
  return param_1 >> 8 & 0xffffff00 | param_1 & 0xff;
}

