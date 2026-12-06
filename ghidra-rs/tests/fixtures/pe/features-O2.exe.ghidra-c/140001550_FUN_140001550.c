
uint FUN_140001550(uint param_1)

{
  return param_1 & 0xff | (param_1 & 0xffff00) << 8;
}

