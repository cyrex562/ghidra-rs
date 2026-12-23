
uint sqlite3Utf8Read(long *param_1)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  byte *pbVar4;
  uint uVar5;
  
  pbVar3 = (byte *)*param_1;
  *param_1 = (long)(pbVar3 + 1);
  pbVar4 = pbVar3 + 2;
  bVar1 = *pbVar3;
  uVar2 = (uint)bVar1;
  if (0xbf < bVar1) {
    uVar5 = (uint)(byte)sqlite3_db_config_aFlagOp[(ulong)(uint)bVar1 + 0x60];
    if ((char)pbVar3[1] < -0x40) {
      do {
        *param_1 = (long)pbVar4;
        pbVar3 = pbVar4 + -1;
        bVar1 = *pbVar4;
        pbVar4 = pbVar4 + 1;
        uVar5 = *pbVar3 & 0x3f | uVar5 << 6;
      } while ((char)bVar1 < -0x40);
    }
    uVar2 = 0xfffd;
    if ((0x7f < uVar5 && uVar5 >> 1 != 0x7fff) && uVar5 >> 0xb != 0x1b) {
      uVar2 = uVar5;
    }
  }
  return uVar2;
}

