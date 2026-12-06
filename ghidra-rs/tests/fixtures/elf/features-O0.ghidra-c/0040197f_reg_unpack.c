
uint reg_unpack(uint param_1)

{
  uint local_c;
  
  local_c = CONCAT31(local_c._1_3_,(char)param_1) & 0xffffff07;
  local_c = CONCAT31(local_c._1_3_,
                     (byte)local_c | ((byte)(param_1 >> 3) & 1) * '\b' |
                     (byte)((param_1 >> 4 & 0xf) << 4));
  local_c = local_c & 0xffff;
  return local_c;
}

