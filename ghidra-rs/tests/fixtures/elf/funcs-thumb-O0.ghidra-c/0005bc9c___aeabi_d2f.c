
/* WARNING: Unknown calling convention -- yet parameter storage is locked */

f32 __aeabi_d2f(void)

{
  uint in_r0;
  uint in_r1;
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  f32 in_s0;
  
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u64 sign@[???] */
  uVar5 = in_r1 & 0x7fffffff;
  if (uVar5 + 0xc7f00000 < uVar5 + 0xb8100000) {
                    /* Unresolved local var: u64 roundBits@[???] */
    if ((in_r0 & 0x1fffffff) < 0x10000001) {
      return in_s0;
    }
  }
  else {
    if (0x7fefffff < uVar5 && (uint)(in_r0 == 0) <= 0x7ff00000 - uVar5) {
      return in_s0;
    }
    if (uVar5 < 0x47f00000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u64 significand@[???] */
      uVar4 = -(uVar5 >> 0x14) + 0x381;
      if (uVar4 < 0x35) {
                    /* Unresolved local var: u64 roundBits@[???] */
        uVar1 = (uVar5 >> 0x14) - 1 & 0x3f;
        uVar3 = in_r1 & 0xfffff | 0x100000;
        uVar6 = in_r0 >> (0x20 - uVar1 & 0xff) | uVar3 << uVar1;
        iVar2 = in_r0 << uVar1;
        if (-1 < (int)(uVar1 - 0x20)) {
          iVar2 = 0;
          uVar6 = in_r0 << (uVar1 - 0x20 & 0xff);
        }
        uVar4 = in_r0 >> (uVar4 & 0xff) | uVar3 << (0x20 - uVar4 & 0xff);
        uVar5 = -(uVar5 >> 0x14) + 0x361;
        if (-1 < (int)uVar5) {
          uVar4 = uVar3 >> (uVar5 & 0xff);
        }
        if ((uVar4 & 0x1fffffff | (uint)(iVar2 != 0 || uVar6 != 0)) < 0x10000001) {
          return in_s0;
        }
        return in_s0;
      }
    }
  }
  return in_s0;
}

