
f64 ldexp__func_146(f64 x,i32 n)

{
  undefined4 in_register_00000018;
  ulonglong uVar1;
  int iVar2;
  uint in__r4;
  uint uVar3;
  ulonglong uVar4;
  int iVar5;
  uint uVar6;
  longlong lVar7;
  int iVar8;
  double in_f1;
  undefined1 local_58;
  uint local_18;
  uint uStack_c;
  
                    /* Unresolved local var: u64 mantissa_mask@[???]
                       Unresolved local var: u64 repr@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: i32 exponent@[???] */
  uVar1 = CONCAT44(in_register_00000018,n);
  if (!NAN(in_f1)) {
                    /* Unresolved local var: u64 remove_sign@[???] */
    local_18 = (uint)((ulonglong)in_f1 >> 0x20);
    uStack_c = SUB84(in_f1,0);
    in__r4 = uStack_c;
    if ((local_18 >> 0x14 & 0x7ff) < 0x7ff) {
      uVar3 = local_18 << 1 | uStack_c >> 0x1f;
      uVar4 = (ulonglong)(local_18 >> 0x14) & 0x7ff;
      if (uVar3 == 0) {
        lVar7 = LZCOUNT(uStack_c << 1) + 0x20;
      }
      else {
        lVar7 = LZCOUNT(uVar3);
      }
      if ((local_18 >> 0x14 & 0x7ff) == 0) {
        uVar4 = 0xb - lVar7;
      }
      iVar5 = (int)uVar4;
      local_58 = (undefined1)((ulonglong)in_f1 >> 0x38);
      if (n < 0) {
        iVar8 = (int)-uVar1;
        if (-iVar5 < n) {
          return (f64)CONCAT44(local_18 - (int)((-uVar1 & 0xffffffff) << 0x14),uStack_c);
        }
                    /* Unresolved local var: u6 shift@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
        if (n < -0x34 - iVar5) {
          return (f64)((ulonglong)in_f1 & 0xffffffff);
        }
        iVar2 = 1 - (n + iVar5);
        if (iVar2 <= iVar8) {
          iVar8 = iVar2;
        }
        uVar3 = iVar8 - 1U & 0x3f;
        uVar6 = 0x100000;
        if (iVar5 < 1) {
          uVar6 = 0;
        }
        uVar6 = uVar6 | local_18 & 0xfffff;
        uVar1 = (ulonglong)
                (uStack_c >> uVar3 | uVar6 << (0x20 - uVar3 & 0x3f) | uVar6 >> (uVar3 - 0x20 & 0x3f)
                );
        uVar3 = ((uVar6 >> uVar3) + (uint)(0xfffffffffffffffe < uVar1)) * -0x80000000 |
                (uint)((uVar1 + 1 & 0xffffffff) >> 1);
        if (((ulonglong)in_f1 & 0x8000000000000000) == 0) {
          return (f64)((ulonglong)CONCAT14(local_58,uVar3) & 0x80ffffffff);
        }
        return (f64)((ulonglong)CONCAT14(local_58,uVar3) & 0x80ffffffff);
      }
      if (n <= 0x7fe - iVar5) {
        if ((longlong)(uVar4 + uVar1) < 1) {
          uVar3 = uStack_c << (n - 0x20U & 0x3f);
          return (f64)CONCAT44(local_18 << (n & 0x3fU) | uStack_c >> (0x20U - n & 0x3f) | uVar3 |
                               local_18 & 0x80000000,uVar3);
        }
        if (iVar5 < 1) {
                    /* Unresolved local var: u64 result@[???] */
          uVar3 = uStack_c >> (0x20 - (1U - iVar5) & 0x3f);
          return (f64)CONCAT44((uint)((uVar4 + uVar1 & 0xffffffff) << 0x14) |
                               (local_18 << (1U - iVar5 & 0x3f) | uVar3 |
                               uStack_c << (-iVar5 - 0x1fU & 0x3f)) & 0xfffff |
                               local_18 & 0x80000000,uVar3);
        }
        return (f64)CONCAT44(n * 0x100000 + local_18,uStack_c);
      }
      if (((ulonglong)in_f1 & 0x8000000000000000) != 0) {
        return (f64)CONCAT44(&DAT_00010280,uStack_c);
      }
      uVar1 = ZEXT48(&DAT_00010394);
    }
  }
  return (f64)CONCAT44((int)uVar1,in__r4);
}

