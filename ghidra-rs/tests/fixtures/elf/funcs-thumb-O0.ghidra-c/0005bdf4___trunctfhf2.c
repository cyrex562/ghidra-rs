
f16 __trunctfhf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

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
  
  uVar4 = a.hi._4_4_;
  local_30[2] = (uint)a.hi;
  local_30[1] = a.lo._4_4_;
  local_30[0] = (uint)a.lo;
                    /* Unresolved local var: u16 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???] */
  uVar5 = uVar4 & 0x7fffffff;
  if (uVar5 + 0xc00f0000 < uVar5 + 0xbff10000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar5 = uVar4 & 0x3f;
    if (uVar5 < 0x20 ||
        0x20 - uVar5 < (uint)(-local_30[2] < (uint)(-local_30[1] < (uint)(local_30[0] == 0)))) {
      uVar8 = (uVar4 >> 6) + 0x4000;
      if ((local_30[0] == 0 && local_30[2] == 0) && (local_30[1] == 0 && uVar5 == 0x20)) {
        uVar8 = uVar8 + (uVar4 >> 6 & 1);
      }
    }
    else {
      uVar8 = (uVar4 >> 6) + 0x4001;
    }
  }
  else if (uVar5 < 0x7fff0000 ||
           0x7fff0000 - uVar5 <
           (uint)(-local_30[2] < (uint)(-local_30[1] < (uint)(local_30[0] == 0)))) {
    uVar8 = 0x7c00;
    if (uVar5 < 0x400f0000) {
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
      uVar10 = 0x3ff1 - (uVar5 >> 0x10);
      uVar8 = 0;
      if (uVar10 < 0x71) {
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
        uVar9 = (uVar5 >> 0x10) + 0xf;
        local_30[3] = uVar4 & 0xffff | 0x10000;
        local_34 = 0;
        local_38 = 0;
        local_3c = 0;
        local_40 = 0;
        iVar1 = -(uVar9 >> 3 & 0xc);
        local_60[0] = local_30[0];
        uVar5 = *(uint *)((int)local_60 + iVar1 + 0x34);
        local_60[1] = local_30[1];
        local_60[2] = local_30[2];
        local_60[3] = local_30[3];
        uStack_50 = 0;
        uVar8 = *(uint *)((int)local_60 + iVar1 + 0x38) | *(uint *)((int)local_60 + iVar1 + 0x30);
        local_44 = 0;
        local_48 = 0;
        local_4c = 0;
        uVar6 = (uVar10 & 0x7f) >> 5;
        uVar9 = uVar9 & 0x1f;
        bVar2 = (uVar8 | uVar5 | *(uint *)((int)local_60 + iVar1 + 0x3c)) << uVar9 == 0;
        bVar3 = ((uVar5 | uVar8) >> 1) >> (uVar9 ^ 0x1f) == 0;
        uVar10 = uVar10 & 0x1f;
        uVar9 = local_60[uVar6 + 3];
        uVar5 = uVar10 ^ 0x1f;
        iVar1 = (local_60[uVar6 + 1] << 1) << uVar5;
        uVar7 = local_60[uVar6 + 2] >> uVar10 | (uVar9 << 1) << uVar5;
        uVar5 = local_60[uVar6 + 1] >> uVar10 | (local_60[uVar6 + 2] << 1) << uVar5;
        uVar8 = (uVar9 >> uVar10) >> 6;
        uVar9 = uVar9 >> uVar10 & 0x3f;
        if (uVar9 < 0x20 ||
            0x20 - uVar9 <
            (uint)(-uVar7 < (uint)(-uVar5 < (uint)((local_60[uVar6] >> uVar10 == 0 && iVar1 == 0) &&
                                                  (bVar2 && bVar3))))) {
          if ((((local_60[uVar6] >> uVar10 == 0 && iVar1 == 0) && (bVar2 && bVar3)) && uVar7 == 0)
              && (uVar5 == 0 && uVar9 == 0x20)) {
            uVar8 = (uVar8 & 1) + uVar8;
          }
        }
        else {
          uVar8 = uVar8 + 1;
        }
      }
    }
  }
  else {
    uVar8 = uVar4 >> 6 & 0x1ff | 0x7e00;
  }
  return (f16)(float)(uVar8 | uVar4 >> 0x10 & 0x8000);
}

