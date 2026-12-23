
uint crc16(byte *param_1,int param_2)

{
  uint uVar1;
  
  if (param_2 < 1) {
    uVar1 = 0xffff;
  }
  else {
    uVar1 = 0xffff;
    do {
      uVar1 = (uint)*(ushort *)(crc_table + ((uint)(*param_1 >> 4) ^ uVar1 >> 0xc) * 2) ^ uVar1 << 4
      ;
      uVar1 = (uint)(ushort)((ushort)(uVar1 << 4) ^
                            *(ushort *)(crc_table + ((uVar1 >> 0xc ^ (uint)*param_1) & 0xf) * 2));
      param_1 = param_1 + 1;
      param_2 = param_2 + -1;
    } while (param_2 != 0);
  }
  return uVar1;
}

