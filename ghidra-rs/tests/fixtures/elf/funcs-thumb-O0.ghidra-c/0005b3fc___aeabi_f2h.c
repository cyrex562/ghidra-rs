
u16 __aeabi_f2h(u32 a)

{
  ushort uVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[DW_OP_reg0(r0)]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u16 absResult@[???] */
  uVar3 = a & 0x7fffffff;
  if (uVar3 + 0xc7800000 < uVar3 + 0xb8800000) {
                    /* Unresolved local var: u32 roundBits@[???] */
    uVar1 = (ushort)(uVar3 >> 0xd);
    if ((a & 0x1fff) < 0x1001) {
      uVar2 = (short)(uVar3 >> 0xd) + 0x4000;
      if ((a & 0x1fff) == 0x1000) {
        uVar2 = uVar2 + (uVar1 & 1);
      }
    }
    else {
      uVar2 = uVar1 + 0x4001;
    }
  }
  else if (uVar3 < 0x7f800001) {
    uVar2 = 0x7c00;
    if (uVar3 < 0x47800000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar5 = 0x71 - (uVar3 >> 0x17);
      uVar2 = 0;
      if (uVar5 < 0x18) {
        uVar4 = a & 0x7fffff | 0x800000;
                    /* Unresolved local var: u32 roundBits@[???] */
        uVar6 = uVar4 >> (uVar5 & 0xff) & 0x1fff;
        if (uVar4 << ((uVar3 >> 0x17) + 0xf & 0x1f) != 0) {
          uVar6 = uVar6 | 1;
        }
        uVar2 = (ushort)((uVar4 >> (uVar5 & 0xff)) >> 0xd);
        if (uVar6 < 0x1001) {
          if (uVar6 == 0x1000) {
            uVar2 = (uVar2 & 1) + uVar2;
          }
        }
        else {
          uVar2 = uVar2 + 1;
        }
      }
    }
  }
  else {
    uVar2 = (ushort)(uVar3 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar2 | (ushort)(a >> 0x10) & 0x8000;
}

