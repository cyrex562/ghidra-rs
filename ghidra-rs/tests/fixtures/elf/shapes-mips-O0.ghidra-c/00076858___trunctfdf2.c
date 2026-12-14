
f64 __trunctfdf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  bool bVar1;
  int iVar2;
  bool bVar3;
  bool bVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint local_48 [16];
  
  uVar12 = a.hi._4_4_;
  local_48[0xe] = (uint)a.hi;
  local_48[0xd] = a.lo._4_4_;
  local_48[0xc] = (uint)a.lo;
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
  uVar8 = uVar12 & 0x7fffffff;
  if (uVar8 + 0xc3ff0000 < uVar8 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar5 = local_48[0xd] & 0xfffffff ^ 0x8000000;
    uVar8 = local_48[0xd] >> 0x1c | local_48[0xe] << 4;
    uVar9 = uVar12 << 4 | local_48[0xe] >> 0x1c;
    bVar1 = 0x8000000 < (local_48[0xd] & 0xfffffff);
    if (uVar5 == 0) {
      bVar1 = local_48[0xc] != 0;
    }
    if (bVar1) {
      uVar9 = uVar9 + (uVar8 + 1 == 0) + 0x40000000;
      uVar8 = uVar8 + 1;
    }
    else {
      uVar9 = uVar9 + 0x40000000;
      if (local_48[0xc] == 0 && uVar5 == 0) {
        uVar5 = uVar8 + (local_48[0xd] >> 0x1c & 1);
        uVar9 = uVar9 + (uVar5 < uVar8);
        uVar8 = uVar5;
      }
    }
  }
  else {
    uVar5 = local_48[0xd];
    if (local_48[0xd] == 0) {
      uVar5 = local_48[0xc];
    }
    bVar1 = 0x7fff0000 < uVar8;
    if ((uVar8 ^ 0x7fff0000) == 0) {
      bVar1 = local_48[0xe] != 0;
    }
    if (local_48[0xe] == 0 && (uVar8 ^ 0x7fff0000) == 0) {
      bVar1 = uVar5 != 0;
    }
    if (bVar1) {
      uVar8 = local_48[0xd] >> 0x1c | local_48[0xe] << 4;
      uVar9 = (uVar12 & 0x7fff) << 4 | local_48[0xe] >> 0x1c | 0x7ff80000;
    }
    else {
      uVar5 = uVar8 >> 0x10;
      if (local_48[0xe] == 0xffffffff && uVar8 == 0x43feffff || uVar5 < 0x43ff) {
        uVar8 = 0;
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 shift@[???] */
        uVar6 = 0x3c01 - uVar5;
        uVar9 = 0;
        if (uVar6 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
          uVar5 = uVar5 - 1;
          local_48[0xb] = 0;
          local_48[10] = 0;
          local_48[9] = 0;
          local_48[8] = 0;
          local_48[0xf] = uVar12 & 0xffff | 0x10000;
          local_48[0] = local_48[0xc];
          local_48[1] = local_48[0xd];
          local_48[2] = local_48[0xe];
          local_48[3] = local_48[0xf];
          local_48[7] = 0;
          iVar2 = -(uVar5 >> 3 & 0xc);
          uVar8 = uVar6 >> 3 & 0xc;
          local_48[6] = 0;
          local_48[5] = 0;
          local_48[4] = 0;
          uVar16 = *(uint *)((int)local_48 + uVar8 + 8);
          uVar10 = *(uint *)((int)local_48 + iVar2 + 0x34) |
                   *(uint *)((int)local_48 + iVar2 + 0x38) | *(uint *)((int)local_48 + iVar2 + 0x30)
          ;
          uVar11 = *(uint *)((int)local_48 + uVar8 + 4);
          uVar9 = *(uint *)((int)local_48 + uVar8 + 0xc);
          uVar15 = uVar6 & 0x1f ^ 0x1f;
          uVar7 = *(uint *)((int)local_48 + uVar8) >> (uVar6 & 0x1f);
          iVar13 = (uVar11 << 1) << uVar15;
          bVar3 = (uVar10 | *(uint *)((int)local_48 + iVar2 + 0x3c)) << (uVar5 & 0x1f) == 0;
          bVar4 = (uVar10 >> 1) >> (uVar5 & 0x1f ^ 0x1f) == 0;
          uVar14 = uVar16 >> (uVar6 & 0x1f) | (uVar9 << 1) << uVar15;
          uVar5 = uVar11 >> (uVar6 & 0x1f) | (uVar16 << 1) << uVar15;
          uVar10 = uVar5 >> 0x1c;
          uVar5 = uVar5 & 0xfffffff;
          uVar11 = uVar5 ^ 0x8000000;
          uVar8 = uVar10 | uVar14 << 4;
          bVar1 = uVar5 >> 0x1b == 0;
          if (uVar11 == 0) {
            bVar1 = (uVar7 == 0 && iVar13 == 0) && (bVar3 && bVar4);
          }
          uVar9 = (uVar9 >> (uVar6 & 0x1f)) << 4 | uVar14 >> 0x1c;
          if (bVar1) {
            if (((uVar7 == 0 && iVar13 == 0) && (bVar3 && bVar4)) && uVar11 == 0) {
              uVar10 = uVar10 & 1;
              uVar8 = uVar10 + uVar8;
              uVar9 = uVar9 + (uVar8 < uVar10);
            }
          }
          else {
            uVar8 = uVar8 + 1;
            uVar9 = uVar9 + (uVar8 == 0);
          }
        }
      }
      else {
        uVar8 = 0;
        uVar9 = 0x7ff00000;
      }
    }
  }
  return (f64)CONCAT44(uVar9 | uVar12 & 0x80000000,uVar8);
}

