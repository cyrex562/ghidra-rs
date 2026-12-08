
uint FUN_1400018c0(uint param_1)

{
  undefined4 local_18;
  
  local_18 = CONCAT31(local_18._1_3_,(char)param_1) & 0xffffff07;
  local_18 = CONCAT31(local_18._1_3_,
                      (byte)local_18 | ((byte)(param_1 >> 3) & 1) << 3 | (char)(param_1 >> 4) << 4);
  local_18 = CONCAT22((short)(param_1 >> 8),(undefined2)local_18);
  return local_18;
}

