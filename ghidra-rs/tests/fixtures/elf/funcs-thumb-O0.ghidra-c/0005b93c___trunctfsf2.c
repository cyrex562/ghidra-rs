
f32 __trunctfsf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  int iVar1;
  bool bVar2;
  bool bVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint local_60 [4];
  undefined4 uStack_50;
  undefined4 local_4c;
  undefined4 local_48;
  undefined4 local_44;
  undefined4 local_40;
  undefined4 local_3c;
  undefined4 local_38;
  undefined4 local_34;
  uint local_30 [4];
  
  uVar5 = a.hi._4_4_;
  local_30[2] = (uint)a.hi;
  local_30[1] = a.lo._4_4_;
  local_30[0] = (uint)a.lo;
                    /* Unresolved local var: u32 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u32 result@[???] */
  uVar10 = uVar5 & 0x7fffffff;
  if (uVar10 + 0xc07f0000 < uVar10 + 0xbf810000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar6 = local_30[2] >> 0x19 | uVar5 << 7;
    uVar10 = local_30[2] & 0x1ffffff;
    if (uVar10 < 0x1000000 || 0x1000000 - uVar10 < (uint)(-local_30[1] < (uint)(local_30[0] == 0)))
    {
      uVar6 = uVar6 + 0x40000000;
      if ((local_30[0] == 0 && uVar10 == 0x1000000) && local_30[1] == 0) {
        uVar6 = uVar6 + (local_30[2] >> 0x19 & 1);
      }
    }
    else {
      uVar6 = uVar6 + 0x40000001;
    }
  }
  else {
    uVar6 = 0x7f800000;
    if (uVar10 < 0x7fff0000 ||
        0x7fff0000 - uVar10 < (uint)(-local_30[2] < (uint)(-local_30[1] < (uint)(local_30[0] == 0)))
       ) {
      if (uVar10 < 0x407f0000) {
        uVar6 = 0;
                    /* Unresolved local var: u128 significand@[???]
                       Unresolved local var: u32 shift@[???] */
        uVar7 = 0x3f81 - (uVar10 >> 0x10);
        if (uVar7 < 0x71) {
                    /* Unresolved local var: u128 roundBits@[???]
                       Unresolved local var: u128 sticky@[???] */
          uVar9 = (uVar10 >> 0x10) - 1;
          local_30[3] = uVar5 & 0xffff | 0x10000;
          local_34 = 0;
          local_38 = 0;
          local_3c = 0;
          local_40 = 0;
          iVar1 = -(uVar9 >> 3 & 0xc);
          local_60[0] = local_30[0];
          uVar10 = *(uint *)((int)local_60 + iVar1 + 0x34);
          local_60[1] = local_30[1];
          local_60[2] = local_30[2];
          local_60[3] = local_30[3];
          uStack_50 = 0;
          uVar6 = *(uint *)((int)local_60 + iVar1 + 0x38) | *(uint *)((int)local_60 + iVar1 + 0x30);
          local_44 = 0;
          local_48 = 0;
          local_4c = 0;
          uVar8 = (uVar7 & 0x7f) >> 5;
          uVar9 = uVar9 & 0x1f;
          uVar7 = uVar7 & 0x1f;
          uVar4 = uVar7 ^ 0x1f;
          bVar2 = (uVar6 | uVar10 | *(uint *)((int)local_60 + iVar1 + 0x3c)) << uVar9 == 0;
          bVar3 = ((uVar10 | uVar6) >> 1) >> (uVar9 ^ 0x1f) == 0;
          iVar1 = (local_60[uVar8 + 1] << 1) << uVar4;
          uVar9 = local_60[uVar8 + 2] >> uVar7 | (local_60[uVar8 + 3] << 1) << uVar4;
          uVar10 = uVar9 >> 0x19;
          uVar6 = uVar10 | (local_60[uVar8 + 3] >> uVar7) << 7;
          uVar4 = local_60[uVar8 + 1] >> uVar7 | (local_60[uVar8 + 2] << 1) << uVar4;
          uVar9 = uVar9 & 0x1ffffff;
          if (uVar9 < 0x1000000 ||
              0x1000000 - uVar9 <
              (uint)(-uVar4 < (uint)((local_60[uVar8] >> uVar7 == 0 && iVar1 == 0) &&
                                    (bVar2 && bVar3)))) {
            if ((((local_60[uVar8] >> uVar7 == 0 && iVar1 == 0) && (bVar2 && bVar3)) &&
                uVar9 == 0x1000000) && uVar4 == 0) {
              uVar6 = (uVar10 & 1) + uVar6;
            }
          }
          else {
            uVar6 = uVar6 + 1;
          }
        }
      }
    }
    else {
      uVar6 = (local_30[2] >> 0x19 | (uVar5 & 0x7fff) << 7) + 0x7fc00000;
    }
  }
  return (f32)(uVar6 | uVar5 & 0x80000000);
}

