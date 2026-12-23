
uint FUN_1400558d0(longlong *param_1)

{
  byte bVar1;
  uint uVar2;
  uint uVar3;
  byte *pbVar4;
  
  pbVar4 = (byte *)*param_1;
  *param_1 = (longlong)(pbVar4 + 1);
  bVar1 = *pbVar4;
  uVar2 = (uint)bVar1;
  if (0xbf < bVar1) {
    uVar3 = (uint)(byte)"destination database is in use"[(ulonglong)(uint)bVar1 + 4];
    if ((char)pbVar4[1] < -0x40) {
      pbVar4 = pbVar4 + 2;
      do {
        *param_1 = (longlong)pbVar4;
        uVar3 = uVar3 << 6 | pbVar4[-1] & 0x3f;
        bVar1 = *pbVar4;
        pbVar4 = pbVar4 + 1;
      } while ((char)bVar1 < -0x40);
    }
    uVar2 = uVar3;
    if ((uVar3 & 0xfffff800) == 0xd800) {
      uVar2 = 0xfffd;
    }
    if (uVar3 < 0x80) {
      uVar2 = 0xfffd;
    }
    if ((uVar3 & 0xfffffffe) == 0xfffe) {
      uVar2 = 0xfffd;
    }
  }
  return uVar2;
}

