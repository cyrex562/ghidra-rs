
uint FUN_140001870(uint param_1)

{
  byte local_res8;
  
  local_res8 = (byte)param_1;
  return (uint)(local_res8 & 7) | (uint)(local_res8 >> 3 & 1) << 3 | (uint)(local_res8 >> 4) << 4 |
         (param_1 >> 0x10) << 8;
}

