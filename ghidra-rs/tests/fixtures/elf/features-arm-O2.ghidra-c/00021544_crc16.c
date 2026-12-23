
uint crc16(byte *param_1,int param_2)

{
  uint uVar1;
  
  uVar1 = 0xffff;
  if (0 < param_2) {
    do {
      param_2 = param_2 + -1;
      uVar1 = (uint)*(ushort *)(crc_table + ((uint)(*param_1 >> 4) ^ uVar1 >> 0xc) * 2) ^ uVar1 << 4
      ;
      uVar1 = (uVar1 & 0xfff) << 4 ^
              (uint)*(ushort *)(crc_table + (((uint)*param_1 ^ uVar1 >> 0xc) & 0xf) * 2);
      param_1 = param_1 + 1;
    } while (param_2 != 0);
  }
  return uVar1;
}

