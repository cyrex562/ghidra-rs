
uint crc16(long param_1,int param_2)

{
  uint uVar1;
  int local_14;
  uint local_10;
  
  local_10 = 0xffff;
  for (local_14 = 0; local_14 < param_2; local_14 = local_14 + 1) {
    uVar1 = (uint)*(ushort *)
                   (crc_table +
                   (ulong)((int)(uint)*(byte *)(param_1 + local_14) >> 4 ^ local_10 >> 0xc) * 2) ^
            local_10 << 4;
    local_10 = ((uint)*(ushort *)
                       (crc_table +
                       (ulong)(((uint)*(byte *)(param_1 + local_14) ^ uVar1 >> 0xc) & 0xf) * 2) ^
               uVar1 << 4) & 0xffff;
  }
  return local_10;
}

