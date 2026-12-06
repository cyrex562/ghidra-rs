
uint FUN_140001720(uint param_1)

{
  byte local_c;
  
  local_c = (byte)param_1;
  return (uint)(local_c & 7) | (uint)(local_c >> 3 & 1) << 3 | (uint)(local_c >> 4) << 4 |
         (param_1 >> 0x10) << 8;
}

