
uint reg_unpack(uint param_1)

{
  uint local_4;
  
  local_4 = CONCAT31(local_4._1_3_,(char)param_1) & 0xffffff07;
  local_4 = CONCAT31(local_4._1_3_,
                     (byte)local_4 | (byte)((param_1 >> 3 & 1) << 3) |
                     (byte)((param_1 >> 4 & 0xf) << 4));
  local_4 = local_4 & 0xffff;
  return local_4;
}

