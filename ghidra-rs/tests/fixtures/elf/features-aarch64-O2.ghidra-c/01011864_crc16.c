
uint crc16(byte *param_1,uint param_2)

{
  uint uVar1;
  ulong uVar2;
  
  if ((int)param_2 < 1) {
    return 0xffff;
  }
  uVar2 = (ulong)param_2;
  uVar1 = 0xffff;
  do {
    uVar2 = uVar2 - 1;
    uVar1 = (uint)*(ushort *)(&crc_table + (ulong)((uint)(*param_1 >> 4) ^ uVar1 >> 0xc) * 2) ^
            uVar1 << 4;
    uVar1 = (uVar1 & 0xfff) << 4 ^
            (uint)*(ushort *)(&crc_table + (ulong)(((uint)*param_1 ^ uVar1 >> 0xc) & 0xf) * 2);
    param_1 = param_1 + 1;
  } while (uVar2 != 0);
  return uVar1;
}

