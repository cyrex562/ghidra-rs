
f32 __trunctfsf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  int iVar13;
  int iVar14;
  uint uVar15;
  uint uVar16;
  uint local_48 [16];
  
  uVar12 = a.hi._4_4_;
  local_48[0xe] = (uint)a.hi;
  local_48[0xd] = a.lo._4_4_;
  local_48[0xc] = (uint)a.lo;
                    /* Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 result@[???] */
  uVar6 = uVar12 & 0x7fffffff;
  if (uVar6 + 0xc07f0000 < uVar6 + 0xbf810000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar6 = local_48[0xd];
    if (local_48[0xd] == 0) {
      uVar6 = local_48[0xc];
    }
    uVar5 = local_48[0xe] >> 0x19 | uVar12 << 7;
    uVar11 = local_48[0xe] & 0x1ffffff ^ 0x1000000;
    bVar1 = 0x1000000 < (local_48[0xe] & 0x1ffffff);
    if (uVar11 == 0) {
      bVar1 = uVar6 != 0;
    }
    if (bVar1) {
      uVar5 = uVar5 + 0x40000001;
    }
    else {
      uVar5 = uVar5 + 0x40000000;
      if ((local_48[0xc] == 0 && uVar11 == 0) && local_48[0xd] == 0) {
        uVar5 = uVar5 + (local_48[0xe] >> 0x19 & 1);
      }
    }
  }
  else {
    uVar5 = local_48[0xd];
    if (local_48[0xd] == 0) {
      uVar5 = local_48[0xc];
    }
    bVar1 = 0x7fff0000 < uVar6;
    if ((uVar6 ^ 0x7fff0000) == 0) {
      bVar1 = local_48[0xe] != 0;
    }
    if (local_48[0xe] == 0 && (uVar6 ^ 0x7fff0000) == 0) {
      bVar1 = uVar5 != 0;
    }
    if (bVar1) {
      uVar5 = local_48[0xe] >> 0x19 | (uVar12 & 0x7fff) << 7 | 0x7fc00000;
    }
    else {
      uVar11 = uVar6 >> 0x10;
      uVar5 = 0x7f800000;
      if (local_48[0xe] == 0xffffffff && uVar6 == 0x407effff || uVar11 < 0x407f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
        uVar6 = 0x3f81 - uVar11;
        uVar5 = 0;
        if (uVar6 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
          uVar11 = uVar11 - 1;
          local_48[0xb] = 0;
          local_48[10] = 0;
          local_48[9] = 0;
          local_48[8] = 0;
          local_48[0xf] = uVar12 & 0xffff | 0x10000;
          local_48[0] = local_48[0xc];
          local_48[2] = local_48[0xe];
          local_48[1] = local_48[0xd];
          local_48[3] = local_48[0xf];
          local_48[7] = 0;
          iVar14 = -(uVar11 >> 3 & 0xc);
          uVar5 = uVar6 >> 3 & 0xc;
          local_48[6] = 0;
          local_48[5] = 0;
          local_48[4] = 0;
          uVar16 = *(uint *)((int)local_48 + uVar5 + 8);
          uVar8 = *(uint *)((int)local_48 + iVar14 + 0x34) |
                  *(uint *)((int)local_48 + iVar14 + 0x38) |
                  *(uint *)((int)local_48 + iVar14 + 0x30);
          uVar9 = *(uint *)((int)local_48 + uVar5 + 4);
          uVar4 = *(uint *)((int)local_48 + uVar5 + 0xc);
          uVar15 = uVar6 & 0x1f ^ 0x1f;
          uVar7 = *(uint *)((int)local_48 + uVar5) >> (uVar6 & 0x1f);
          uVar10 = uVar9 >> (uVar6 & 0x1f);
          iVar13 = (uVar9 << 1) << uVar15;
          bVar2 = (uVar8 | *(uint *)((int)local_48 + iVar14 + 0x3c)) << (uVar11 & 0x1f) == 0;
          bVar3 = (uVar8 >> 1) >> (uVar11 & 0x1f ^ 0x1f) == 0;
          iVar14 = (uVar16 << 1) << uVar15;
          uVar11 = uVar16 >> (uVar6 & 0x1f) | (uVar4 << 1) << uVar15;
          uVar5 = uVar11 & 0x1ffffff;
          uVar11 = uVar11 >> 0x19;
          uVar8 = uVar5 ^ 0x1000000;
          bVar1 = uVar5 >> 0x18 == 0;
          if (uVar8 == 0) {
            bVar1 = (uVar10 == 0 && iVar14 == 0) &&
                    ((uVar7 == 0 && iVar13 == 0) && (bVar2 && bVar3));
          }
          uVar5 = uVar11 | (uVar4 >> (uVar6 & 0x1f)) << 7;
          if (bVar1) {
            if ((((uVar7 == 0 && iVar13 == 0) && (bVar2 && bVar3)) && uVar8 == 0) &&
                (uVar10 == 0 && iVar14 == 0)) {
              uVar5 = (uVar11 & 1) + uVar5;
            }
          }
          else {
            uVar5 = uVar5 + 1;
          }
        }
      }
    }
  }
  return (f32)(uVar5 | uVar12 & 0x80000000);
}

