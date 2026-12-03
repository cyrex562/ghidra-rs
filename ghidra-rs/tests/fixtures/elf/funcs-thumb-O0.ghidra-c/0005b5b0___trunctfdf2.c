
f64 __trunctfdf2(compiler_rt_f128__struct_0_Abi__struct_1 a)

{
  int iVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  bool bVar9;
  uint local_60 [4];
  undefined4 local_50;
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
                    /* Unresolved local var: u64 absResult@[???]
                       Unresolved local var: u16 srcBits@[???]
                       Unresolved local var: u16 srcExpBits@[???]
                       Unresolved local var: u16 dstBits@[???]
                       Unresolved local var: u16 dstExpBits@[???]
                       Unresolved local var: u64 result@[???] */
  uVar5 = uVar4 & 0x7fffffff;
  if (uVar5 + 0xc3ff0000 < uVar5 + 0xbc010000) {
                    /* Unresolved local var: u128 roundBits@[???] */
    uVar8 = local_30[1] >> 0x1c | local_30[2] << 4;
    uVar2 = uVar4 << 4 | local_30[2] >> 0x1c;
    uVar5 = local_30[1] & 0xfffffff;
    if (0x7ffffff < uVar5 && (uint)(local_30[0] == 0) <= 0x8000000 - uVar5) {
      bVar9 = 0xfffffffe < uVar8;
      uVar8 = uVar8 + 1;
      uVar2 = uVar2 + 0x40000000 + (uint)bVar9;
      goto LAB_0005b694;
    }
    uVar2 = uVar2 + 0x40000000;
    if (local_30[0] != 0 || uVar5 != 0x8000000) goto LAB_0005b694;
    uVar5 = local_30[1] >> 0x1c & 1;
    bVar9 = CARRY4(uVar8,uVar5);
    uVar8 = uVar8 + uVar5;
  }
  else {
    if (0x7ffeffff < uVar5 &&
        (uint)(-local_30[2] < (uint)(-local_30[1] < (uint)(local_30[0] == 0))) <= 0x7fff0000 - uVar5
       ) {
      uVar8 = local_30[1] >> 0x1c | local_30[2] << 4;
      uVar2 = (uVar4 & 0x7fff) << 4 | local_30[2] >> 0x1c | 0x7ff80000;
      goto LAB_0005b694;
    }
    if (0x43feffff < uVar5) {
      uVar8 = 0;
      uVar2 = 0x7ff00000;
      goto LAB_0005b694;
    }
                    /* Unresolved local var: u32 shift@[???]
                       Unresolved local var: u128 significand@[???] */
    uVar7 = 0x3c01 - (uVar5 >> 0x10);
    uVar8 = 0;
    uVar2 = 0;
    if (0x70 < uVar7) goto LAB_0005b694;
                    /* Unresolved local var: u128 sticky@[???]
                       Unresolved local var: u128 roundBits@[???] */
    uVar8 = (uVar5 >> 0x10) - 1;
    local_30[3] = uVar4 & 0xffff | 0x10000;
    local_34 = 0;
    local_38 = 0;
    local_3c = 0;
    local_40 = 0;
    iVar1 = -(uVar8 >> 3 & 0xc);
    local_60[0] = local_30[0];
    uVar5 = *(uint *)((int)local_60 + iVar1 + 0x34);
    local_60[1] = local_30[1];
    local_60[2] = local_30[2];
    local_60[3] = local_30[3];
    uVar2 = *(uint *)((int)local_60 + iVar1 + 0x38) | *(uint *)((int)local_60 + iVar1 + 0x30);
    local_44 = 0;
    local_48 = 0;
    local_4c = 0;
    local_50 = 0;
    uVar6 = (uVar7 & 0x7f) >> 5;
    uVar8 = uVar8 & 0x1f;
    bVar9 = (uVar2 | uVar5 | *(uint *)((int)local_60 + iVar1 + 0x3c)) << uVar8 != 0 ||
            ((uVar5 | uVar2) >> 1) >> (uVar8 ^ 0x1f) != 0;
    uVar7 = uVar7 & 0x1f;
    uVar5 = uVar7 ^ 0x1f;
    iVar1 = (local_60[uVar6 + 1] << 1) << uVar5;
    uVar8 = local_60[uVar6 + 2] >> uVar7 | (local_60[uVar6 + 3] << 1) << uVar5;
    uVar3 = local_60[uVar6 + 1] >> uVar7 | (local_60[uVar6 + 2] << 1) << uVar5;
    uVar2 = (local_60[uVar6 + 3] >> uVar7) << 4 | uVar8 >> 0x1c;
    uVar5 = uVar3 >> 0x1c;
    uVar3 = uVar3 & 0xfffffff;
    uVar8 = uVar5 | uVar8 << 4;
    if (uVar3 < 0x8000001 &&
        (uint)((local_60[uVar6] >> uVar7 != 0 || iVar1 != 0) || bVar9) <= uVar3 + 0xf8000000) {
      if (((local_60[uVar6] >> uVar7 != 0 || iVar1 != 0) || bVar9) || uVar3 != 0x8000000)
      goto LAB_0005b694;
      uVar5 = uVar5 & 1;
      bVar9 = CARRY4(uVar5,uVar8);
      uVar8 = uVar5 + uVar8;
    }
    else {
      bVar9 = 0xfffffffe < uVar8;
      uVar8 = uVar8 + 1;
    }
  }
  uVar2 = uVar2 + bVar9;
LAB_0005b694:
  return (f64)CONCAT44(uVar2 | uVar4 & 0x80000000,uVar8);
}

