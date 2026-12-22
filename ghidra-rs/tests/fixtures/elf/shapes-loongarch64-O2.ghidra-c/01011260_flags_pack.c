
ulong flags_pack(ulong param_1,undefined8 param_2,ulong param_3)

{
  return param_1 & 0x8000000000000000 | (param_3 & 0xfff0) >> 4;
}

