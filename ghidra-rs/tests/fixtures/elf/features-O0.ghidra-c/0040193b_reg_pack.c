
uint reg_pack(uint param_1)

{
  byte local_c;
  
  local_c = (byte)param_1;
  return (param_1 >> 0x10) << 8 |
         (uint)(local_c & 7) | (uint)(local_c >> 3 & 1) << 3 | (uint)(local_c >> 4) << 4;
}

