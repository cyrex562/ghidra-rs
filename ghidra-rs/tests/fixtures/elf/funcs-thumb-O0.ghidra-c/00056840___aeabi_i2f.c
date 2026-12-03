
f32 __aeabi_i2f(i32 a)

{
  byte bVar1;
  byte bVar2;
  byte bVar3;
  byte bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    return DAT_000568cc;
  }
  uVar7 = a;
  if (a < 0) {
    uVar7 = -a;
  }
  uVar6 = LZCOUNT(uVar7) ^ 0x1f;
  if (uVar6 < 0x18) {
    uVar5 = uVar7 << (0x17 - uVar6 & 0xff) ^ 0x800000;
  }
  else {
                    /* Unresolved local var: u5 shift_amt@[???] */
    bVar2 = (byte)a;
    bVar3 = (byte)((uint)a >> 8);
    bVar4 = (byte)((uint)a >> 0x10);
    bVar1 = (byte)((uint)a >> 0x18);
    uVar8 = 7U - LZCOUNT(uVar7) & 0x1f;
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
                             bVar1 >> 6 & 1) << 1 | bVar1 >> 7)) == uVar8) {
      uVar5 = 0xfffffffe;
    }
    uVar5 = uVar5 & (uVar7 >> uVar8 ^ 0x1000000) + 1 >> 1;
  }
  return (f32)(uVar5 + uVar6 * 0x800000 + 0x3f800000 | a & 0x80000000U);
}

