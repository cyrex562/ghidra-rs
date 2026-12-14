
u16 __trunch(u16 x)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  undefined2 in_register_00000012;
  uint uVar6;
  
                    /* Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar4 = x & 0x7fff;
  if ((uVar4 - 0x400 & 0xffff) < 0x7800) {
    uVar4 = uVar4 * 0x2000 + 0x38000000;
  }
  else if (uVar4 < 0x7c00) {
    if ((x & 0x7fff) == 0) {
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u32 resultExponent@[???] */
      uVar4 = uVar4 << (LZCOUNT(uVar4 << 0x10) + 0x28U & 0x1f) ^ 0x800000 |
              (LZCOUNT(uVar4 << 0x10) + 0x1bU & 0x1f) * -0x800000 + 0x38800000;
    }
  }
  else {
    uVar4 = CONCAT22(in_register_00000012,x) << 0xd | 0x7f800000;
  }
                    /* Unresolved local var: i32 e@[???]
                       Unresolved local var: u32 m@[???] */
  uVar6 = (uVar4 & 0x7fffffff) >> 0x17;
  uVar4 = uVar4 | (x & 0x8000) << 0x10;
  if (uVar6 < 0x96) {
    uVar2 = uVar6 - 0x76;
    if (uVar6 < 0x7f) {
      uVar2 = 1;
    }
    uVar6 = 0xffffffff >> (uVar2 & 0x1f);
    if ((uVar6 & uVar4) != 0) {
      uVar4 = uVar4 & ~uVar6;
    }
  }
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[DW_OP_reg2(v0)]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???] */
  uVar6 = uVar4 & 0x7fffffff;
  if (uVar6 + 0xc7800000 < uVar6 + 0xb8800000) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar1 = (ushort)(uVar6 >> 0xd);
    if ((uVar4 & 0x1fff) < 0x1001) {
      uVar5 = uVar1 + 0x4000;
      if ((uVar4 & 0x1fff) == 0x1000) {
        uVar5 = uVar5 + (uVar1 & 1);
      }
    }
    else {
      uVar5 = uVar1 + 0x4001;
    }
  }
  else if (uVar6 < 0x7f800001) {
    uVar6 = uVar6 >> 0x17;
    uVar5 = 0x7c00;
    if (uVar6 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar5 = 0;
      if (0x71 - uVar6 < 0x18) {
        uVar2 = uVar4 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar3 = uVar2 >> (0x71 - uVar6 & 0x1f);
        uVar6 = uVar3 & 0x1fff | (uint)(uVar2 << (uVar6 + 0xf & 0x1f) != 0);
        uVar5 = (ushort)(uVar3 >> 0xd);
        if (uVar6 < 0x1001) {
          if (uVar6 == 0x1000) {
            uVar5 = (uVar5 & 1) + uVar5;
          }
        }
        else {
          uVar5 = uVar5 + 1;
        }
      }
    }
  }
  else {
    uVar5 = (ushort)((uVar4 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar5 | (ushort)(uVar4 >> 0x10) & 0x8000;
}

