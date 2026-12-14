
void sincosh(u16 x,u16 *r_sin,u16 *r_cos)

{
  ushort uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  ushort uVar5;
  uint uVar6;
  f32 in_f12;
  uint local_18;
  uint local_14;
  
                    /* Unresolved local var: f16 s@[???] */
                    /* Unresolved local var: f32 c@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  sincos_f32(in_f12);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 result@[???] */
  uVar6 = local_18 & 0x7fffffff;
  if (uVar6 + 0xc7800000 < uVar6 + 0xb8800000) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar5 = (ushort)(uVar6 >> 0xd);
    if ((local_18 & 0x1fff) < 0x1001) {
      uVar4 = uVar5 + 0x4000;
      if ((local_18 & 0x1fff) == 0x1000) {
        uVar4 = uVar4 + (uVar5 & 1);
      }
    }
    else {
      uVar4 = uVar5 + 0x4001;
    }
  }
  else if (uVar6 < 0x7f800001) {
    uVar6 = uVar6 >> 0x17;
    uVar4 = 0x7c00;
    if (uVar6 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar4 = 0;
      if (0x71 - uVar6 < 0x18) {
        uVar2 = local_18 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar3 = uVar2 >> (0x71 - uVar6 & 0x1f);
        uVar6 = uVar3 & 0x1fff | (uint)(uVar2 << (uVar6 + 0xf & 0x1f) != 0);
        uVar4 = (ushort)(uVar3 >> 0xd);
        if (uVar6 < 0x1001) {
          if (uVar6 == 0x1000) {
            uVar4 = (uVar4 & 1) + uVar4;
          }
        }
        else {
          uVar4 = uVar4 + 1;
        }
      }
    }
  }
  else {
    uVar4 = (ushort)((local_18 & 0x3fffff) >> 0xd) | 0x7e00;
  }
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u32 aAbs@[???] */
  uVar6 = local_14 & 0x7fffffff;
  if (uVar6 + 0xc7800000 < uVar6 + 0xb8800000) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar1 = (ushort)(uVar6 >> 0xd);
    if ((local_14 & 0x1fff) < 0x1001) {
      uVar5 = uVar1 + 0x4000;
      if ((local_14 & 0x1fff) == 0x1000) {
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
        uVar2 = local_14 & 0x7fffff | 0x800000;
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
    uVar5 = (ushort)((local_14 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  *r_sin = uVar4 | (ushort)(local_18 >> 0x10) & 0x8000;
  *r_cos = uVar5 | (ushort)(local_14 >> 0x10) & 0x8000;
  return;
}

