
uint sqlite3Utf8Read(long *param_1)

{
  byte bVar1;
  uint uVar2;
  byte *pbVar3;
  
  pbVar3 = (byte *)*param_1;
  *param_1 = (long)(pbVar3 + 1);
  bVar1 = *pbVar3;
  uVar2 = (uint)bVar1;
  if (0xbf < bVar1) {
    uVar2 = (uint)(byte)sqlite3Utf8Trans1[bVar1 - 0xc0];
    if ((pbVar3[1] & 0xc0) == 0x80) {
      pbVar3 = pbVar3 + 2;
      do {
        *param_1 = (long)pbVar3;
        uVar2 = uVar2 * 0x40 + (pbVar3[-1] & 0x3f);
        bVar1 = *pbVar3;
        pbVar3 = pbVar3 + 1;
      } while ((bVar1 & 0xc0) == 0x80);
      if (((uVar2 < 0x80) || ((uVar2 & 0xfffff800) == 0xd800)) || ((uVar2 & 0xfffffffe) == 0xfffe))
      {
        return 0xfffd;
      }
    }
    else if ((byte)sqlite3Utf8Trans1[bVar1 - 0xc0] < 0x80) {
      return 0xfffd;
    }
  }
  return uVar2;
}

