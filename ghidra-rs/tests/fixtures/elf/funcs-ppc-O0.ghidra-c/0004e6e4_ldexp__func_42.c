
void ldexp__func_42(f80 *x,i32 n)

{
  ushort uVar1;
  compiler_rt_f80__struct_2_Abi *a;
  compiler_rt_f80__struct_2_Abi *b;
  undefined4 uVar2;
  ushort uVar4;
  uint uVar3;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  int iVar8;
  compiler_rt_comparef_Order cVar10;
  ulonglong uVar9;
  longlong lVar11;
  int iVar12;
  ulonglong in_r5;
  longlong lVar13;
  ulonglong uVar14;
  uint uVar16;
  uint uVar17;
  ulonglong uVar15;
  ulonglong uVar18;
  int local_fc [17];
  int local_b8 [34];
  int local_30 [12];
  
                    /* Unresolved local var: u80 mantissa_mask@[???]
                       Unresolved local var: i32 exponent@[???] */
  a = *(compiler_rt_f80__struct_2_Abi **)n;
  b = *(compiler_rt_f80__struct_2_Abi **)(n + 4);
  uVar1 = *(ushort *)(n + 8);
  uVar18 = (ulonglong)uVar1;
  cVar10 = __cmpxf2(a,b);
  if (cVar10 == eq) {
                    /* Unresolved local var: u80 remove_sign@[???] */
    uVar14 = uVar18 & 0x7fff;
    if (uVar14 == 0x7fff) {
      if ((~ZEXT48(a) & 0xffffffff) >> 0x1f != 0) goto LAB_0004e79c;
    }
    else if (uVar14 < 0x7fff) {
LAB_0004e79c:
      uVar16 = (int)a << 1 | (uint)b >> 0x1f;
      uVar9 = (uVar18 & 0x7fff) << 1 | (ulonglong)((uint)a >> 0x1f);
      if (uVar16 == 0) {
        lVar13 = LZCOUNT((int)b << 1) + 0x20;
      }
      else {
        lVar13 = LZCOUNT(uVar16);
      }
      if (uVar9 == 0) {
        lVar13 = lVar13 + 0x40;
      }
      else {
        lVar13 = LZCOUNT((int)uVar9) + 0x20;
      }
      if ((uVar1 & 0x7fff) == 0) {
        uVar14 = 0x40 - lVar13;
      }
      uVar16 = (uint)in_r5;
      uVar4 = uVar1 & 0x8000;
      iVar12 = (int)uVar14;
      if ((int)uVar16 < 0) {
        if ((int)uVar16 <= -iVar12) {
          if ((int)uVar16 < -0x40 - iVar12) {
            uVar16 = 0;
            *(undefined4 *)((int)x + 4) = 0;
          }
          else {
            lVar11 = 1 - (in_r5 + uVar14);
            lVar13 = -in_r5;
            if ((int)lVar11 <= (int)-in_r5) {
              lVar13 = lVar11;
            }
            if (b == (compiler_rt_f80__struct_2_Abi *)0x0) {
              uVar16 = 0x40 - (int)LZCOUNT((uint)&a[-1].field_0xf & ~(uint)a);
            }
            else {
              uVar16 = 0x20 - (int)LZCOUNT((uint)&b[-1].field_0xf & ~(uint)b);
            }
            uVar18 = uVar18 << 0x20 | uVar18 | 0x10000;
            if (uVar18 == 0) {
              iVar12 = 0x40;
            }
            else {
              iVar12 = 0x20 - (int)LZCOUNT(uVar1 + 0xffff & ~(uint)uVar18);
            }
            if (b == (compiler_rt_f80__struct_2_Abi *)0x0 &&
                a == (compiler_rt_f80__struct_2_Abi *)0x0) {
              uVar16 = iVar12 + 0x40;
            }
            iVar8 = -((uint)((lVar13 - 1U & 0xffffffff) >> 3) & 0xc);
            uVar3 = *(uint *)((int)local_30 + iVar8 + 4);
            iVar12 = *(int *)((int)local_30 + iVar8);
            uVar6 = *(uint *)((int)local_30 + iVar8 + 8);
            uVar7 = (uint)(lVar13 - 1U);
            uVar5 = uVar7 & 0x1f;
            uVar17 = 0x20 - uVar5;
            uVar15 = (ulonglong)
                     (uVar6 << (uVar17 & 0x3f) | *(uint *)((int)local_30 + iVar8 + 0xc) >> uVar5);
            uVar14 = (ulonglong)(uVar3 << (uVar17 & 0x3f) | uVar6 >> uVar5);
            uVar18 = (ulonglong)(0xfffffffffffffffe < uVar15);
            uVar9 = uVar14 + uVar18;
            *(uint *)((int)x + 4) =
                 ((uint)((uVar9 & 0xffffffff) << 0x1f) | (uint)((uVar15 + 1 & 0xffffffff) >> 1)) &
                 ~(uint)((uVar7 & 0x7f) == (uVar16 & 0x7f));
            uVar16 = (uint)((uVar9 & 0xffffffff) >> 1) |
                     ((iVar12 << (uVar17 & 0x3f) | uVar3 >> uVar5) + (uint)CARRY8(uVar14,uVar18)) *
                     -0x80000000;
          }
          *(uint *)x = uVar16;
          *(ushort *)((int)x + 8) = uVar4;
          return;
        }
      }
      else {
        if (0x7ffe - iVar12 < (int)uVar16) {
          *(undefined4 *)((int)x + 4) = 0;
          *(undefined4 *)x = 0x80000000;
          *(ushort *)((int)x + 8) = uVar1 | 0x7fff;
          return;
                    /* Unresolved local var: u7 shift@[???]
                       Unresolved local var: u80 result@[???]
                       Unresolved local var: bool exact_tie@[???] */
        }
        if ((longlong)(uVar14 + in_r5) < 1) {
          uVar7 = (uint)((in_r5 & 0xffffffff) >> 3) & 0xc;
          uVar16 = uVar16 & 0x1f;
          uVar3 = *(uint *)((int)local_fc + uVar7 + 8);
          uVar6 = *(uint *)((int)local_fc + uVar7 + 4);
          iVar12 = *(int *)((int)local_fc + uVar7);
          *(uint *)((int)x + 4) = uVar3 << uVar16;
          *(uint *)x = uVar6 << uVar16 | uVar3 >> (0x20 - uVar16 & 0x3f);
          *(ushort *)((int)x + 8) =
               (ushort)(iVar12 << uVar16) | (ushort)(uVar6 >> (0x20 - uVar16 & 0x3f)) | uVar4;
          return;
        }
        if (iVar12 < 1) {
                    /* Unresolved local var: u80 result@[???] */
          uVar6 = (uint)((1 - uVar14 & 0xffffffff) >> 3) & 0xc;
          uVar3 = (uint)(1 - uVar14) & 0x1f;
          uVar16 = *(uint *)((int)local_b8 + uVar6 + 4);
          *(uint *)x = *(int *)((int)local_b8 + uVar6) << uVar3 | uVar16 >> (0x20 - uVar3 & 0x3f);
          *(uint *)((int)x + 4) = uVar16 << uVar3;
          *(ushort *)((int)x + 8) = (ushort)(uVar14 + in_r5) | uVar4;
          return;
        }
      }
      *(compiler_rt_f80__struct_2_Abi **)x = a;
      *(compiler_rt_f80__struct_2_Abi **)((int)x + 4) = b;
      *(ushort *)((int)x + 8) = uVar1 + (short)in_r5;
      return;
    }
  }
  uVar2 = *(undefined4 *)(n + 8);
  *(undefined4 *)((int)x + 0xc) = *(undefined4 *)(n + 0xc);
  *(undefined4 *)((int)x + 8) = uVar2;
  uVar2 = *(undefined4 *)n;
  *(undefined4 *)((int)x + 4) = *(undefined4 *)(n + 4);
  *(undefined4 *)x = uVar2;
  return;
}

