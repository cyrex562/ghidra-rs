
uint crc16(long param_1,int param_2)

{
  uint uVar1;
  uint local_10;
  int local_c;
  
  local_10 = 0xffff;
  for (local_c = 0; local_c < param_2; local_c = local_c + 1) {
    uVar1 = (uint)*(ushort *)
                   (crc_table +
                   (ulong)((uint)(*(byte *)(param_1 + local_c) >> 4) ^ local_10 >> 0xc) * 2) ^
            local_10 << 4;
    local_10 = ((uint)*(ushort *)
                       (crc_table +
                       (ulong)(((uint)*(byte *)(param_1 + local_c) ^ uVar1 >> 0xc) & 0xf) * 2) ^
               uVar1 << 4) & 0xffff;
  }
  return local_10;
}

