
f16 __floatunsihf(u32 a)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    return (f16)DAT_00051e94;
  }
  uVar5 = LZCOUNT(a);
  uVar6 = uVar5 ^ 0x1f;
  if (uVar6 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    return (f16)(float)((a << (10 - (uVar6 & 0xf) & 0xff) ^ 0x400) + (0x2e - uVar5) * 0x400);
  }
  if (uVar6 < 0x10) {
    uVar6 = 0x14 - uVar5 & 0x1f;
    bVar2 = (byte)a;
    bVar3 = (byte)(a >> 8);
    bVar4 = (byte)(a >> 0x10);
    bVar1 = (byte)(a >> 0x18);
    return (f16)(float)((~(uint)(LZCOUNT((uint)(byte)((((((((bVar2 & 1) << 1 | bVar2 >> 1 & 1) << 1
                                                          | bVar2 >> 2 & 1) << 1 | bVar2 >> 3 & 1)
                                                         << 1 | bVar2 >> 4 & 1) << 1 |
                                                       bVar2 >> 5 & 1) << 1 | bVar2 >> 6 & 1) << 1 |
                                                     bVar2 >> 7) << 0x18 |
                                         (uint)(byte)((((((((bVar3 & 1) << 1 | bVar3 >> 1 & 1) << 1
                                                          | bVar3 >> 2 & 1) << 1 | bVar3 >> 3 & 1)
                                                         << 1 | bVar3 >> 4 & 1) << 1 |
                                                       bVar3 >> 5 & 1) << 1 | bVar3 >> 6 & 1) << 1 |
                                                     bVar3 >> 7) << 0x10 |
                                         (uint)(byte)((((((((bVar4 & 1) << 1 | bVar4 >> 1 & 1) << 1
                                                          | bVar4 >> 2 & 1) << 1 | bVar4 >> 3 & 1)
                                                         << 1 | bVar4 >> 4 & 1) << 1 |
                                                       bVar4 >> 5 & 1) << 1 | bVar4 >> 6 & 1) << 1 |
                                                     bVar4 >> 7) << 8 |
                                         (uint)(byte)((((((((bVar1 & 1) << 1 | bVar1 >> 1 & 1) << 1
                                                          | bVar1 >> 2 & 1) << 1 | bVar1 >> 3 & 1)
                                                         << 1 | bVar1 >> 4 & 1) << 1 |
                                                       bVar1 >> 5 & 1) << 1 | bVar1 >> 6 & 1) << 1 |
                                                     bVar1 >> 7)) == uVar6) &
                        ((a >> uVar6 ^ 0x800) + 1 & 0xffff) >> 1) + (0x2e - uVar5) * 0x400);
  }
  return (f16)DAT_00051e98;
}

