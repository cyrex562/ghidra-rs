
uint FUN_140001530(uint param_1)

{
  return param_1 & 0xff | param_1 >> 8 & 0xffff00;
}

