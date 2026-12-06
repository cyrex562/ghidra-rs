
uint crc16(byte *param_1,int param_2)

{
  byte *pbVar1;
  byte bVar2;
  uint uVar3;
  
  if (param_2 < 1) {
    return 0xffff;
  }
  uVar3 = 0xffff;
  pbVar1 = param_1 + param_2;
  do {
    bVar2 = *param_1;
    param_1 = param_1 + 1;
    uVar3 = uVar3 << 4 ^
            (uint)*(ushort *)(crc_table + (ulong)(uVar3 >> 0xc ^ (uint)(bVar2 >> 4)) * 2);
    uVar3 = (uVar3 << 4 ^
            (uint)*(ushort *)(crc_table + (ulong)((uVar3 >> 0xc ^ (uint)bVar2) & 0xf) * 2)) & 0xffff
    ;
  } while (pbVar1 != param_1);
  return uVar3;
}

