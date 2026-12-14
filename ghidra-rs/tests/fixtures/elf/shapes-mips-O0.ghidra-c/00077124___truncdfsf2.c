
f32 __truncdfsf2(f64 a)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  int iVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  
  uVar10 = SUB84(a,0);
  uVar11 = (uint)((ulonglong)a >> 0x20);
                    /* Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 aRep@[???]
                       Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u64 sign@[???]
                       Unresolved local var: u64 aAbs@[???]
                       Unresolved local var: u32 result@[???] */
  uVar7 = uVar11 & 0x7fffffff;
  if (uVar7 + 0xc7f00000 < uVar7 + 0xb8100000) {
                    /* Unresolved local var: u64 roundBits@[???] */
    iVar5 = (int)((ulonglong)((longlong)a << 3) >> 0x20);
    if ((uVar10 & 0x1fffffff) < 0x10000001) {
      uVar4 = iVar5 + 0x40000000;
      if ((uVar10 & 0x1fffffff) == 0x10000000) {
        uVar4 = uVar4 + (uVar10 >> 0x1d & 1);
      }
    }
    else {
      uVar4 = iVar5 + 0x40000001;
    }
  }
  else {
    bVar1 = 0x7ff00000 < uVar7;
    if (uVar7 == 0x7ff00000) {
      bVar1 = uVar10 != 0;
    }
    if (bVar1) {
      uVar4 = uVar10 >> 0x1d | (uVar11 & 0x7ffff) << 3 | 0x7fc00000;
    }
    else {
      uVar7 = uVar7 >> 0x14;
      uVar4 = 0x7f800000;
      if (uVar7 < 0x47f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u64 significand@[???] */
        uVar6 = 0x381 - uVar7;
        uVar4 = 0;
        if (uVar6 < 0x35) {
                    /* Unresolved local var: u64 roundBits@[???] */
          uVar7 = uVar7 - 1;
          uVar2 = uVar11 & 0xfffff | 0x100000;
          uVar8 = uVar10 << (uVar7 & 0x1f);
          uVar3 = uVar2 >> (uVar6 & 0x1f);
          uVar9 = uVar8;
          uVar4 = uVar2 << (uVar7 & 0x1f) | (uVar10 >> 1) >> ((uVar7 & 0x3f ^ 0x1f) & 0x1f);
          if ((uVar7 & 0x20) != 0) {
            uVar9 = 0;
            uVar4 = uVar8;
          }
          uVar8 = uVar3;
          uVar7 = (uVar2 << 1) << ((uVar6 ^ 0x1f) & 0x1f) | uVar10 >> (uVar6 & 0x1f);
          if ((uVar6 & 0x20) != 0) {
            uVar8 = 0;
            uVar7 = uVar3;
          }
          uVar10 = uVar7 & 0x1fffffff | (uint)(uVar9 != 0 || uVar4 != 0);
          uVar4 = uVar7 >> 0x1d | uVar8 << 3;
          if (uVar10 < 0x10000001) {
            if (uVar10 == 0x10000000) {
              uVar4 = (uVar7 >> 0x1d & 1) + uVar4;
            }
          }
          else {
            uVar4 = uVar4 + 1;
          }
        }
      }
    }
  }
  return (f32)(uVar4 | uVar11 & 0x80000000);
}

