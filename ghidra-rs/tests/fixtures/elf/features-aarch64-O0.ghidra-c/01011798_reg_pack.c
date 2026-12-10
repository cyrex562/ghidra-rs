
uint reg_pack(uint param_1)

{
  byte local_4;
  
  local_4 = (byte)param_1;
  return param_1 & 7 | (local_4 >> 3 & 1) << 3 | (uint)(local_4 >> 4) << 4 | (param_1 >> 0x10) << 8;
}

