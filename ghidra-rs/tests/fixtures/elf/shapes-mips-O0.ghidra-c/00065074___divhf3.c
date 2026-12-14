
u16 __divhf3(u16 a,u16 b)

{
  f32 fVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  f32 fVar7;
  f32 in_f12;
  f32 in_f14;
  
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u32 result@[???] */
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 dstMinNormal@[???]
                       Unresolved local var: u16 a@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u32 result@[???] */
  fVar7 = div_f32(in_f12,in_f14);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[DW_OP_reg2(v0)]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar1 = (f32)ABS((float)fVar7);
  if ((int)fVar1 + 0xc7800000U < (int)fVar1 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar2 = (ushort)((uint)fVar1 >> 0xd);
    if (((uint)fVar7 & 0x1fff) < 0x1001) {
      uVar5 = uVar2 + 0x4000;
      if (((uint)fVar7 & 0x1fff) == 0x1000) {
        uVar5 = uVar5 + (uVar2 & 1);
      }
    }
    else {
      uVar5 = uVar2 + 0x4001;
    }
  }
  else if ((uint)fVar1 < 0x7f800001) {
    uVar6 = (uint)fVar1 >> 0x17;
    uVar5 = 0x7c00;
    if (uVar6 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar5 = 0;
      if (0x71 - uVar6 < 0x18) {
        uVar3 = (uint)fVar7 & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 denormalizedSignificand@[???]
                       Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar4 = uVar3 >> (0x71 - uVar6 & 0x1f);
        uVar6 = uVar4 & 0x1fff | (uint)(uVar3 << (uVar6 + 0xf & 0x1f) != 0);
        uVar5 = (ushort)(uVar4 >> 0xd);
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
    uVar5 = (ushort)(((uint)fVar7 & 0x3fffff) >> 0xd) | 0x7e00;
  }
  return uVar5 | (ushort)((uint)fVar7 >> 0x10) & 0x8000;
}

