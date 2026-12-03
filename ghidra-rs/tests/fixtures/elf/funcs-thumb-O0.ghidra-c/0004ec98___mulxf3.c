
void __mulxf3(compiler_rt_f80__struct_2_Abi a,compiler_rt_f80__struct_2_Abi b)

{
  longlong lVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  uint *puVar4;
  uint uVar5;
  uint uVar6;
  int iVar7;
  uint uVar8;
  uint uVar9;
  undefined1 *puVar10;
  uint uVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  int iVar17;
  bool bVar18;
  uint in_stack_00000010;
  uint local_38;
  uint local_34;
  ushort local_30;
  
  uVar12 = a._12_4_;
  local_38 = a._8_4_;
  puVar4 = (uint *)a.mantissa;
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 ZSignificandBits@[???]
                       Unresolved local var: u80 signBit@[???]
                       Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u64 quietBit@[???]
                       Unresolved local var: u80 significandMask@[???]
                       Unresolved local var: u80 absMask@[???]
                       Unresolved local var: u80 qnanRep@[???]
                       Unresolved local var: u80 infRep@[???]
                       Unresolved local var: u80 minNormalRep@[???]
                       Unresolved local var: u64 aSignificand@[???]
                       Unresolved local var: u32 aExponent@[???]
                       Unresolved local var: u32 bExponent@[???]
                       Unresolved local var: i32 scale@[???]
                       Unresolved local var: u64 bSignificand@[???]
                       Unresolved local var: u16 left_align_shift@[???]
                       Unresolved local var: u64 productHi@[???]
                       Unresolved local var: i32 productExponent@[???]
                       Unresolved local var: u64 productLo@[???]
                       Unresolved local var: u80 result@[???] */
  iVar17 = 0;
  uVar13 = (uint)b.mantissa & 0x7fff;
  uVar5 = (in_stack_00000010 ^ (uint)b.mantissa) & 0x8000;
  uVar16 = in_stack_00000010 & 0x7fff;
  bVar18 = 0x8001 < (uVar13 - 0x7fff & 0xffff);
  uVar6 = uVar5;
  if (bVar18) {
    uVar6 = uVar16 - 0x7fff & 0xffff;
  }
  local_30 = (ushort)uVar5;
  if (bVar18 && 0x8001 < uVar6) {
LAB_0004ee60:
                    /* Unresolved local var: u64 plolo@[???]
                       Unresolved local var: u64 plohi@[???]
                       Unresolved local var: u64 philo@[???]
                       Unresolved local var: u64 r0@[???]
                       Unresolved local var: u64 r1@[???] */
    uVar6 = (uint)((ulonglong)(uint)b._8_4_ * (ulonglong)local_38);
    uVar5 = (uint)((ulonglong)(uint)b._8_4_ * (ulonglong)local_38 >> 0x20);
    uVar2 = (ulonglong)local_38 * (ulonglong)(b._12_4_ | 0x80000000);
    uVar11 = (uint)uVar2;
    uVar3 = (ulonglong)(uint)b._8_4_ * (ulonglong)(uVar12 | 0x80000000);
    uVar15 = (uint)uVar3;
    uVar8 = uVar5 + uVar11;
    lVar1 = (ulonglong)(uVar12 | 0x80000000) * (ulonglong)(b._12_4_ | 0x80000000) + (uVar2 >> 0x20)
            + (uVar3 >> 0x20);
    uVar9 = (uint)lVar1;
    uVar11 = (uint)CARRY4(uVar5,uVar11);
    uVar12 = uVar8 + uVar15;
    iVar17 = uVar16 + uVar13 + iVar17;
    uVar5 = uVar9 + uVar11 + (uint)CARRY4(uVar8,uVar15);
    uVar16 = (int)((ulonglong)lVar1 >> 0x20) +
             (uint)(CARRY4(uVar9,uVar11) || CARRY4(uVar9 + uVar11,(uint)CARRY4(uVar8,uVar15)));
    uVar13 = iVar17 - 0x3fff;
    if ((int)uVar16 < 0) {
      uVar13 = iVar17 - 0x3ffe;
      if ((int)uVar13 < 0x7fff) goto LAB_0004ef0c;
LAB_0004eed8:
      local_34 = 0x80000000;
      goto LAB_0004eee0;
    }
    uVar11 = uVar6 >> 0x1f;
    uVar16 = uVar16 * 2 | uVar5 >> 0x1f;
    uVar5 = uVar5 * 2 | uVar12 >> 0x1f;
    uVar6 = uVar6 << 1;
    uVar12 = uVar12 * 2 | uVar11;
    if (0x7ffe < (int)uVar13) goto LAB_0004eed8;
LAB_0004ef0c:
    if ((int)uVar13 < 1) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: bool sticky@[???] */
      uVar11 = -uVar13 + 1;
      if (uVar11 < 0x40) {
                    /* Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: bool inexact@[???] */
        uVar9 = uVar13 - 1 & 0x3f;
        uVar8 = uVar9 - 0x20;
        bVar18 = -1 < (int)uVar8;
        iVar17 = uVar6 << uVar9;
        if (bVar18) {
          iVar17 = 0;
        }
        uVar15 = uVar6 >> (0x20 - uVar9 & 0xff) | uVar12 << uVar9;
        if (bVar18) {
          uVar15 = uVar6 << (uVar8 & 0xff);
        }
        uVar14 = uVar5 >> (0x20 - uVar9 & 0xff) | uVar16 << uVar9;
        uVar9 = uVar5 << uVar9;
        if (bVar18) {
          uVar14 = uVar5 << (uVar8 & 0xff);
          uVar9 = 0;
        }
        uVar13 = -uVar13 - 0x1f;
        bVar18 = -1 < (int)uVar13;
        uVar6 = uVar6 >> (uVar11 & 0xff) | uVar12 << (0x20 - uVar11 & 0xff);
        if (bVar18) {
          uVar6 = uVar12 >> (uVar13 & 0xff);
        }
        uVar6 = uVar9 | uVar6 | (uint)(iVar17 != 0 || uVar15 != 0);
        uVar12 = uVar12 >> (uVar11 & 0xff);
        if (bVar18) {
          uVar12 = 0;
        }
        uVar12 = uVar14 | uVar12;
        uVar5 = uVar5 >> (uVar11 & 0xff) | uVar16 << (0x20 - uVar11 & 0xff);
        uVar11 = uVar16 >> (uVar11 & 0xff);
        if (bVar18) {
          uVar5 = uVar16 >> (uVar13 & 0xff);
          uVar11 = 0;
        }
        uVar16 = uVar11 | 0x80000000;
        uVar13 = 0;
        goto LAB_0004efc8;
      }
LAB_0004ef28:
      local_34 = 0;
      local_38 = 0;
    }
    else {
      uVar13 = uVar13 & 0xffff;
LAB_0004efc8:
      bVar18 = 0x80000000 - uVar12 < (uint)(uVar6 == 0);
      uVar11 = uVar5 + 1;
      if (uVar12 < 0x80000000 || bVar18) {
        uVar11 = uVar5;
      }
      uVar8 = uVar11 & 1;
      uVar9 = uVar16 + (0xfffffffe < uVar5);
      uVar5 = uVar13 + CARRY4(uVar16,(uint)(0xfffffffe < uVar5));
      if (uVar12 < 0x80000000 || bVar18) {
        uVar9 = uVar16;
        uVar5 = uVar13;
      }
      uVar13 = uVar5 + CARRY4(uVar9,(uint)CARRY4(uVar11,uVar8));
      local_38 = uVar11 + uVar8;
      if (uVar6 != 0 || uVar12 != 0x80000000) {
        uVar13 = uVar5;
        local_38 = uVar11;
      }
      uVar5 = uVar9 + CARRY4(uVar11,uVar8);
      if (uVar6 != 0 || uVar12 != 0x80000000) {
        uVar5 = uVar9;
      }
      bVar18 = (uVar13 & 0xffff) == 0;
      local_34 = uVar5 | 0x80000000;
      if (bVar18) {
        local_34 = uVar5 & 0x7fffffff;
      }
      if (!bVar18) {
        local_30 = local_30 | (ushort)uVar13;
      }
    }
  }
  else {
    if (0x7ffe < uVar13 &&
        (uint)(uVar12 < 0x80000000 || 0x80000000 - uVar12 < (uint)(local_38 == 0)) <=
        0x7fff - uVar13) {
      puVar10 = (undefined1 *)&local_38;
      local_34 = uVar12 | 0x40000000;
      local_30 = (short)b.mantissa;
      goto LAB_0004f040;
    }
    if (0x7ffe < uVar16 &&
        (uint)((uint)b._12_4_ < 0x80000000 || 0x80000000 - b._12_4_ < (uint)(b._8_4_ == 0)) <=
        0x7fff - uVar16) {
      puVar10 = (undefined1 *)&local_38;
      local_38 = b._8_4_;
      local_34 = b._12_4_ | 0x40000000;
      local_30 = (short)in_stack_00000010;
      goto LAB_0004f040;
    }
    if ((local_38 == 0 && uVar13 == 0x7fff) && uVar12 == 0x80000000) {
      if ((b._8_4_ == 0 && uVar16 == 0) && b._12_4_ == 0) {
        puVar10 = __anon_1006647417;
        goto LAB_0004f040;
      }
    }
    else {
      if (!((b._8_4_ == 0 && uVar16 == 0x7fff) && b._12_4_ == -0x80000000)) {
        bVar18 = (local_38 != 0 || uVar13 != 0) || uVar12 != 0;
        uVar6 = 0;
        if (bVar18) {
          uVar6 = b._8_4_ | uVar16;
        }
        if (bVar18 && (uVar6 != 0 || b._12_4_ != 0)) {
          if (uVar13 < 2 && (uint)(0x7fffffff < uVar12) <= uVar13 - 1) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
            iVar7 = LZCOUNT(local_38) + 0x20;
            if (uVar12 != 0) {
              iVar7 = LZCOUNT(uVar12);
            }
            iVar17 = 1 - iVar7;
            uVar12 = local_38 >> (0x20U - iVar7 & 0xff) | uVar12 << iVar7;
            uVar6 = iVar7 - 0x20;
            if (-1 < (int)uVar6) {
              uVar12 = local_38 << (uVar6 & 0xff);
            }
            local_38 = local_38 << iVar7;
            if (-1 < (int)uVar6) {
              local_38 = 0;
            }
          }
          if (uVar16 < 2 && (uint)(0x7fffffff < (uint)b._12_4_) <= uVar16 - 1) {
                    /* Unresolved local var: u64 integerBit@[???]
                       Unresolved local var: u7 shift@[???] */
            iVar7 = LZCOUNT(b._8_4_) + 0x20;
            if (b._12_4_ != 0) {
              iVar7 = LZCOUNT(b._12_4_);
            }
            b._12_4_ = (uint)b._8_4_ >> (0x20U - iVar7 & 0xff) | b._12_4_ << iVar7;
            uVar6 = iVar7 - 0x20;
            if (-1 < (int)uVar6) {
              b._12_4_ = b._8_4_ << (uVar6 & 0xff);
            }
            b._8_4_ = b._8_4_ << iVar7;
            if (-1 < (int)uVar6) {
              b._8_4_ = 0;
            }
            iVar17 = (iVar17 - iVar7) + 1;
          }
          goto LAB_0004ee60;
        }
        goto LAB_0004ef28;
      }
      if ((local_38 == 0 && uVar13 == 0) && uVar12 == 0) {
        puVar10 = __anon_1006647417;
        goto LAB_0004f040;
      }
    }
    local_34 = 0x80000000;
LAB_0004eee0:
    local_38 = 0;
    local_30 = (ushort)(in_stack_00000010 ^ (uint)b.mantissa) | 0x7fff;
  }
  puVar10 = (undefined1 *)&local_38;
LAB_0004f040:
  uVar6 = *(uint *)((int)puVar10 + 4);
  uVar12 = *(uint *)((int)puVar10 + 8);
  *puVar4 = *(uint *)puVar10;
  puVar4[1] = uVar6;
  *(short *)(puVar4 + 2) = (short)uVar12;
  return;
}

