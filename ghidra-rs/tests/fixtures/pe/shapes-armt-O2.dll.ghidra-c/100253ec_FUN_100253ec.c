
uint FUN_100253ec(uint param_1)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
  if (param_1 == 0) {
    return 0;
  }
  uVar8 = param_1;
  if ((int)param_1 < 0) {
    uVar8 = -param_1;
  }
  uVar7 = LZCOUNT(uVar8) ^ 0x1f;
  if (uVar7 < 0x18) {
    uVar5 = uVar8 << (0x17 - uVar7 & 0xff) ^ 0x800000;
  }
  else {
    bVar2 = (byte)param_1;
    bVar3 = (byte)(param_1 >> 8);
    bVar4 = (byte)(param_1 >> 0x10);
    bVar1 = (byte)(param_1 >> 0x18);
    uVar6 = 7U - LZCOUNT(uVar8) & 0x1f;
    uVar5 = 0xffffffff;
    if (LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1 | bVar2 >> 2 & 1) << 1 |
                                bVar2 >> 3 & 1) << 1 | bVar2 >> 4 & 1) << 1 | bVar2 >> 5 & 1) << 1 |
                             bVar2 >> 6 & 1) << 1 | bVar2 >> 7) << 0x18 |
                (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1 | bVar3 >> 2 & 1) << 1 |
                                bVar3 >> 3 & 1) << 1 | bVar3 >> 4 & 1) << 1 | bVar3 >> 5 & 1) << 1 |
                             bVar3 >> 6 & 1) << 1 | bVar3 >> 7) << 0x10 |
                (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1 | bVar4 >> 2 & 1) << 1 |
                                bVar4 >> 3 & 1) << 1 | bVar4 >> 4 & 1) << 1 | bVar4 >> 5 & 1) << 1 |
                             bVar4 >> 6 & 1) << 1 | bVar4 >> 7) << 8 |
                (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1 | bVar1 >> 2 & 1) << 1 |
                                bVar1 >> 3 & 1) << 1 | bVar1 >> 4 & 1) << 1 | bVar1 >> 5 & 1) << 1 |
                             bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) == uVar6) {
      uVar5 = 0xfffffffe;
    }
    uVar5 = uVar5 & (uVar8 >> uVar6 ^ 0x1000000) + 1 >> 1;
  }
  return uVar5 + uVar7 * 0x800000 + 0x3f800000 | param_1 & 0x80000000;
}

