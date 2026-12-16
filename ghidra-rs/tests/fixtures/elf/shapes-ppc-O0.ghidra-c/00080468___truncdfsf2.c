
/* WARNING: Unknown calling convention */

f32 __truncdfsf2(f64 a)

{
  uint uVar1;
  uint uVar2;
  bool bVar3;
  ulonglong uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_10;
  uint uStack_c;
  
  local_10 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u32 result@[???] */
  uVar4 = (ulonglong)local_10 & 0x7fffffff;
  uStack_c = SUB84(a,0);
  if ((uVar4 - 0x38100000 & 0xffffffff) < (uVar4 - 0x47f00000 & 0xffffffff)) {
                    /* Unresolved local var: u64 roundBits@[???] */
    uVar5 = (uint)(((ulonglong)local_10 & 0x1fffffff) << 3) | uStack_c >> 0x1d;
    if (((ulonglong)a & 0x1fffffff) < 0x10000001) {
      uVar5 = uVar5 + 0x40000000;
      if (((ulonglong)a & 0x1fffffff) == 0x10000000) {
        uVar5 = uVar5 + (uStack_c >> 0x1d & 1);
      }
    }
    else {
      uVar5 = uVar5 + 0x40000001;
    }
  }
  else {
    bVar3 = uStack_c != 0;
    if (uVar4 != 0x7ff00000) {
      bVar3 = 0x7ff00000 < uVar4;
    }
    if (bVar3) {
      uVar5 = (uint)(uVar4 << 3) & 0x3ffff8 | uStack_c >> 0x1d | 0x7fc00000;
    }
    else {
      uVar7 = local_10 >> 0x14 & 0x7ff;
      uVar5 = 0x7f800000;
      if (uVar7 < 0x47f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u64 significand@[???] */
        uVar6 = -uVar7 + 0x381;
        uVar5 = 0;
        if (uVar6 < 0x35) {
                    /* Unresolved local var: u64 sticky@[???]
                       Unresolved local var: u64 roundBits@[???] */
          uVar8 = local_10 & 0xfffff | 0x100000;
          uVar5 = uVar7 - 1 & 0x3f;
          uVar1 = (uint)(uStack_c << uVar5 != 0 ||
                        ((uVar8 << uVar5 != 0 || uStack_c >> (0x20 - uVar5 & 0x3f) != 0) ||
                        uStack_c << (uVar5 - 0x20 & 0x3f) != 0));
          uVar7 = uStack_c >> (uVar6 & 0x3f) | uVar8 << (0x20 - uVar6 & 0x3f) |
                  uVar8 >> (-uVar7 + 0x361 & 0x3f);
          uVar2 = uVar7 >> 0x1d;
          uVar7 = uVar7 & 0x1fffffff;
          uVar5 = (uVar8 >> (uVar6 & 0x3f)) << 3 | uVar2;
          if ((uVar7 | uVar1) < 0x10000001) {
            if ((uVar7 | uVar1) == 0x10000000) {
              uVar5 = (uVar2 & 1) + uVar5;
            }
          }
          else {
            uVar5 = uVar5 + 1;
          }
        }
      }
    }
  }
  return (f32)(uVar5 | local_10 & 0x80000000);
}

