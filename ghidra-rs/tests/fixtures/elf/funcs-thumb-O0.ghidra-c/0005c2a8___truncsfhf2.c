
/* WARNING: Unknown calling convention */

f16 __truncsfhf2(f32 a)

{
  uint uVar1;
  f32 fVar2;
  uint uVar3;
  uint uVar4;
  
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[DW_OP_reg14(lr)]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar2 = (f32)ABS((float)a);
  if ((int)fVar2 + 0xc7800000U < (int)fVar2 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    if (((uint)a & 0x1fff) < 0x1001) {
      uVar1 = ((uint)fVar2 >> 0xd) + 0x4000;
      if (((uint)a & 0x1fff) == 0x1000) {
        uVar1 = uVar1 + ((uint)fVar2 >> 0xd & 1);
      }
    }
    else {
      uVar1 = ((uint)fVar2 >> 0xd) + 0x4001;
    }
  }
  else if ((uint)fVar2 < 0x7f800001) {
    uVar1 = 0x7c00;
    if ((uint)fVar2 < 0x47800000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar4 = 0x71 - ((uint)fVar2 >> 0x17);
      uVar1 = 0;
      if (uVar4 < 0x18) {
                    /* Unresolved local var: u32 roundBits@[???] */
        uVar1 = (uint)a & 0x7fffff | 0x800000;
        uVar3 = uVar1 >> (uVar4 & 0xff) & 0x1fff;
        if (uVar1 << (((uint)fVar2 >> 0x17) + 0xf & 0x1f) != 0) {
          uVar3 = uVar3 | 1;
        }
        uVar1 = (uVar1 >> (uVar4 & 0xff)) >> 0xd;
        if (uVar3 < 0x1001) {
          if (uVar3 == 0x1000) {
            uVar1 = (uVar1 & 1) + uVar1;
          }
        }
        else {
          uVar1 = uVar1 + 1;
        }
      }
    }
  }
  else {
    uVar1 = (uint)fVar2 >> 0xd & 0x1ff | 0x7e00;
  }
  return (f16)(float)(uVar1 | (uint)a >> 0x10 & 0x8000);
}

