
/* WARNING: Removing unreachable block (ram,0x0005ef3c) */
/* WARNING: Removing unreachable block (ram,0x0005edcc) */
/* WARNING: Removing unreachable block (ram,0x0005ee28) */
/* WARNING: Removing unreachable block (ram,0x0005ee2c) */
/* WARNING: Removing unreachable block (ram,0x0005ee30) */
/* WARNING: Removing unreachable block (ram,0x0005edc8) */
/* WARNING: Unknown calling convention */

f64 fmod_f64(f64 x,f64 y)

{
  bool bVar1;
  ulonglong uVar2;
  ulonglong uVar3;
  longlong lVar4;
  uint uVar5;
  ulonglong uVar6;
  ulonglong uVar7;
  ulonglong uVar8;
  ulonglong uVar9;
  ulonglong uVar10;
  uint local_18;
  uint local_10;
  
                    /* Unresolved local var: u64 uy@[???]
                       Unresolved local var: i32 ex@[???]
                       Unresolved local var: i32 ey@[???]
                       Unresolved local var: u64 i@[???]
                       Unresolved local var: u64 ux@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 bits_minus_1@[???] */
  uVar10 = (ulonglong)y & 0xffffffff;
  local_18 = (uint)((ulonglong)y >> 0x20);
  uVar6 = (ulonglong)x & 0xffffffff;
  uVar7 = ((ulonglong)local_18 & 0x7fffffff) << 1 | (ulonglong)y >> 0x1f & 1;
  local_10 = (uint)((ulonglong)x >> 0x20);
  uVar2 = (ulonglong)local_10;
  uVar8 = ((ulonglong)y & 0x7fffffff) << 1;
  uVar3 = uVar8 | uVar7;
  if ((uVar3 != 0) && (!NAN((double)y))) {
    uVar3 = (ulonglong)(local_10 >> 0x14) & 0x7ff;
    if (uVar3 != 0x7ff) {
      uVar9 = ((ulonglong)local_10 & 0x7fffffff) << 1 | (ulonglong)x >> 0x1f & 1;
      bVar1 = uVar9 <= uVar7;
      if (uVar9 == uVar7) {
        bVar1 = ((ulonglong)x & 0x7fffffff) << 1 <= uVar8;
      }
      if (bVar1) {
        uVar3 = ((ulonglong)x & 0x7fffffff ^ (ulonglong)y & 0x7fffffff) << 1;
        uVar2 = uVar3 | uVar9 ^ uVar7;
        if (uVar2 != 0) goto LAB_0005ed58;
      }
      else {
        uVar7 = (ulonglong)(local_18 >> 0x14) & 0x7ff;
        if ((local_10 >> 0x14 & 0x7ff) == 0) {
          do {
          } while( true );
        }
        uVar2 = (uVar2 & 0xfffff) << 0x20 | uVar2 & 0xfffff | 0x100000;
        if ((local_18 >> 0x14 & 0x7ff) == 0) {
          do {
          } while( true );
        }
        uVar8 = ((ulonglong)local_18 & 0xfffff) << 0x20 | (ulonglong)local_18 & 0xfffff | 0x100000;
        if ((uint)uVar7 < (uint)uVar3) {
          lVar4 = uVar3 - uVar7;
          do {
            uVar3 = uVar6 - uVar10;
            uVar9 = uVar2 - (uVar8 + (uVar6 < uVar10));
            if ((-1 < (longlong)uVar9) && (uVar6 = uVar3, uVar2 = uVar9, uVar3 == 0 && uVar9 == 0))
            goto LAB_0005ef20;
            uVar2 = (uVar2 & 0x7fffffff) << 1 | (uVar6 & 0xffffffff) >> 0x1f;
            uVar6 = (uVar6 & 0x7fffffff) * 2;
            lVar4 = lVar4 + -1;
          } while (lVar4 != 0);
          uVar9 = uVar6 - uVar10;
          uVar8 = uVar2 - (uVar8 + (uVar6 < uVar10));
          uVar3 = uVar7;
        }
        else {
          uVar9 = uVar6 - uVar10;
          uVar8 = uVar2 - (uVar8 + (uVar6 < uVar10));
        }
        if (((longlong)uVar8 < 0) || (uVar6 = uVar9, uVar2 = uVar8, uVar9 != 0 || uVar8 != 0)) {
          uVar5 = (uint)uVar2;
          if (((uVar2 & 0xffffffff) != 0x100000) && ((uVar2 & 0xffffffff) < 0x100000)) {
            do {
              uVar7 = (uVar2 & 0x7fffffff) << 1 | (uVar6 & 0xffffffff) >> 0x1f;
              uVar5 = (uint)uVar7;
              uVar8 = uVar2 & 0xfff80000;
              uVar6 = (uVar6 & 0x7fffffff) << 1;
              uVar3 = uVar3 - 1;
              uVar2 = uVar7;
            } while (uVar8 == 0);
          }
          if ((int)uVar3 < 1) {
            uVar5 = uVar5 >> (1U - (int)uVar3 & 0x3f);
          }
          else {
            uVar5 = uVar5 - 0x100000 | (uint)((uVar3 & 0xffffffff) << 0x14);
          }
          return (f64)CONCAT44(uVar5 | local_10 & 0x80000000,uVar5);
        }
      }
LAB_0005ef20:
      return (f64)CONCAT44(0x10000,(int)uVar3);
    }
  }
LAB_0005ed58:
  return (f64)CONCAT44((int)uVar2,(int)uVar3);
}

