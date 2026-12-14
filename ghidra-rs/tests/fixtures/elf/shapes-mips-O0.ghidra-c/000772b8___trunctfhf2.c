
u16 __trunctfhf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  bool bVar1;
  bool bVar2;
  bool bVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  ushort uVar7;
  int iVar8;
  uint uVar9;
  int iVar10;
  int iVar11;
  uint uVar12;
  uint uVar13;
  uint uVar14;
  uint uVar15;
  uint uVar16;
  uint local_48 [16];
  
  uVar5 = a.hi._4_4_;
  local_48[0xe] = (uint)a.hi;
  local_48[0xd] = a.lo._4_4_;
  local_48[0xc] = (uint)a.lo;
                    /* Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???] */
  uVar6 = uVar5 & 0x7fffffff;
  if (uVar6 + 0xc00f0000 < uVar6 + 0xbff10000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar6 = local_48[0xd];
    if (local_48[0xd] == 0) {
      uVar6 = local_48[0xc];
    }
    uVar12 = uVar5 & 0x3f ^ 0x20;
    bVar1 = 0x20 < (uVar5 & 0x3f);
    if (uVar12 == 0) {
      bVar1 = local_48[0xe] != 0;
    }
    if (local_48[0xe] == 0 && uVar12 == 0) {
      bVar1 = uVar6 != 0;
    }
    uVar4 = (ushort)(uVar5 >> 6);
    if (bVar1) {
      uVar7 = uVar4 + 0x4001;
    }
    else {
      uVar7 = uVar4 + 0x4000;
      if ((local_48[0xc] == 0 && local_48[0xe] == 0) && (local_48[0xd] == 0 && uVar12 == 0)) {
        uVar7 = uVar7 + (uVar4 & 1);
      }
    }
  }
  else {
    uVar12 = local_48[0xd];
    if (local_48[0xd] == 0) {
      uVar12 = local_48[0xc];
    }
    bVar1 = 0x7fff0000 < uVar6;
    if ((uVar6 ^ 0x7fff0000) == 0) {
      bVar1 = local_48[0xe] != 0;
    }
    if (local_48[0xe] == 0 && (uVar6 ^ 0x7fff0000) == 0) {
      bVar1 = uVar12 != 0;
    }
    if (bVar1) {
      uVar7 = (ushort)((uVar5 & 0x7fff) >> 6) | 0x7e00;
    }
    else {
      uVar12 = uVar6 >> 0x10;
      uVar7 = 0x7c00;
      if (local_48[0xe] == -1 && uVar6 == 0x400effff || uVar12 < 0x400f) {
                    /* Unresolved local var: u32 aExp@[???]
                       Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
        uVar6 = 0x3ff1 - uVar12;
        uVar7 = 0;
        if (uVar6 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
          local_48[0xb] = 0;
          local_48[10] = 0;
          local_48[9] = 0;
          local_48[8] = 0;
          local_48[0xf] = uVar5 & 0xffff | 0x10000;
          uVar12 = uVar12 + 0xf;
          uVar15 = uVar6 >> 3 & 0xc;
          local_48[0] = local_48[0xc];
          local_48[3] = local_48[0xf];
          local_48[1] = local_48[0xd];
          local_48[2] = local_48[0xe];
          local_48[7] = 0;
          local_48[6] = 0;
          local_48[5] = 0;
          local_48[4] = 0;
          uVar16 = *(uint *)((int)local_48 + uVar15 + 8);
          iVar8 = -(uVar12 >> 3 & 0xc);
          uVar9 = *(uint *)((int)local_48 + iVar8 + 0x34) |
                  *(uint *)((int)local_48 + iVar8 + 0x38) | *(uint *)((int)local_48 + iVar8 + 0x30);
          uVar13 = *(uint *)((int)local_48 + uVar15 + 4);
          uVar14 = uVar6 & 0x1f ^ 0x1f;
          uVar5 = *(uint *)((int)local_48 + uVar15 + 0xc);
          iVar10 = (uVar13 << 1) << uVar14;
          bVar2 = (uVar9 | *(uint *)((int)local_48 + iVar8 + 0x3c)) << (uVar12 & 0x1f) == 0;
          bVar3 = (uVar9 >> 1) >> (uVar12 & 0x1f ^ 0x1f) == 0;
          uVar15 = *(uint *)((int)local_48 + uVar15) >> (uVar6 & 0x1f);
          uVar12 = uVar5 >> (uVar6 & 0x1f);
          uVar9 = uVar16 >> (uVar6 & 0x1f);
          iVar11 = (uVar5 << 1) << uVar14;
          uVar5 = uVar12 & 0x3f;
          uVar13 = uVar13 >> (uVar6 & 0x1f);
          uVar6 = uVar5 ^ 0x20;
          iVar8 = (uVar16 << 1) << uVar14;
          uVar7 = (ushort)(uVar12 >> 6);
          bVar1 = uVar5 < 0x20;
          if ((uVar9 == 0 && iVar11 == 0) && uVar6 == 0) {
            bVar1 = (uVar13 == 0 && iVar8 == 0) &&
                    ((uVar15 == 0 && iVar10 == 0) && (bVar2 && bVar3));
          }
          if (bVar1) {
            if ((((uVar15 == 0 && iVar10 == 0) && (bVar2 && bVar3)) && (uVar9 == 0 && iVar11 == 0))
                && ((uVar13 == 0 && iVar8 == 0) && uVar6 == 0)) {
              uVar7 = (uVar7 & 1) + uVar7;
            }
          }
          else {
            uVar7 = uVar7 + 1;
          }
        }
      }
    }
  }
  return uVar7 | a.hi._6_2_ & 0x8000;
}

