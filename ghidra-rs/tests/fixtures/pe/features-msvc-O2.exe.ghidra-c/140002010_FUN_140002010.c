
uint FUN_140002010(uint param_1)

{
  return param_1 & 0xff | (param_1 >> 0x10) << 8;
}

