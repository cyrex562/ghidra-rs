
/* WARNING: Unknown calling convention */

u16 __truncsfhf2(f32 a)

{
  uint uVar1;
  float fVar2;
  short sVar3;
  float fVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  undefined4 in_f1;
  
  fVar2 = (float)(double)CONCAT44(a,in_f1);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 aRep@[???]
                       Unresolved local var: u32 sign@[???]
                       Unresolved local var: u32 aAbs@[???]
                       Unresolved local var: u16 absResult@[???] */
  fVar4 = ABS(fVar2);
  if ((int)fVar4 + 0xc7800000U < (int)fVar4 + 0xb8800000U) {
                    /* Unresolved local var: u32 roundBits@[???] */
    sVar3 = (short)((uint)fVar2 >> 0xd);
    if (((uint)fVar2 & 0x1fff) < 0x1001) {
      uVar5 = sVar3 + 0x4000;
      if (((uint)fVar2 & 0x1fff) == 0x1000) {
        uVar5 = uVar5 + ((ushort)((uint)fVar2 >> 0xd) & 1);
      }
    }
    else {
      uVar5 = sVar3 + 0x4001;
    }
  }
  else if ((uint)fVar4 < 0x7f800001) {
    uVar6 = (uint)fVar2 >> 0x17 & 0xff;
    uVar5 = 0x7c00;
    if (uVar6 < 0x8f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u32 significand@[???] */
      uVar5 = 0;
      if (0x71 - uVar6 < 0x18) {
                    /* Unresolved local var: u32 sticky@[???]
                       Unresolved local var: u32 roundBits@[???] */
        uVar7 = (uint)fVar2 & 0x7fffff | 0x800000;
        uVar1 = uVar7 >> (0x71 - uVar6 & 0x3f);
        uVar6 = uVar1 & 0x1fff | (uint)(uVar7 << (uVar6 + 0xf & 0x1f) != 0);
        uVar5 = (ushort)(uVar1 >> 0xd);
        if (uVar6 < 0x1001) {
          if (uVar6 == 0x1000) {
            uVar5 = ((ushort)(uVar1 >> 0xd) & 1) + uVar5;
          }
        }
        else {
          uVar5 = uVar5 + 1;
        }
      }
    }
  }
  else {
    uVar5 = (ushort)((uint)fVar2 >> 0xd) & 0x1ff | 0x7e00;
  }
  return uVar5 | (ushort)((uint)fVar2 >> 0x10) & 0x8000;
}

