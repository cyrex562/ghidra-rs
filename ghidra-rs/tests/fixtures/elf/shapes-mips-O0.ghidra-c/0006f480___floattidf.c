
f64 __floattidf(i128 a)

{
  uint uVar1;
  uint uVar2;
  int iVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  uint uVar11;
  uint uVar12;
  uint local_28 [8];
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u64 sign_bit@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u8 exp@[???] */
  uVar8 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar6 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar1 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar5 = (uint)a;
  if ((uVar5 == 0 && uVar6 == 0) && (uVar1 == 0 && uVar8 == 0)) {
    return 0.0;
  }
  uVar4 = (uint)(uVar1 != 0);
  if (uVar1 == 0) {
    uVar4 = (uint)(uVar5 != 0);
  }
  local_28[0] = uVar5;
  if ((int)uVar8 < 0) {
    local_28[0] = -uVar5;
  }
  local_28[1] = uVar1;
  local_28[2] = uVar6;
  local_28[3] = uVar8;
  if ((int)uVar8 < 0) {
    local_28[1] = -(uVar1 + (uVar5 != 0));
    local_28[2] = -uVar6 - uVar4;
    local_28[3] = -(uVar8 + (uVar6 != 0) + (uint)(-uVar6 < uVar4));
  }
  iVar3 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    iVar3 = LZCOUNT(local_28[1]);
  }
  uVar4 = LZCOUNT(local_28[2]) + 0x20;
  if (local_28[3] != 0) {
    uVar4 = LZCOUNT(local_28[3]);
  }
  uVar2 = iVar3 + 0x40;
  if (local_28[2] != 0 || local_28[3] != 0) {
    uVar2 = uVar4;
  }
  uVar4 = uVar2 ^ 0x7f;
  if (uVar4 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar1 = 0x34 - uVar4;
    uVar6 = local_28[0] << (uVar1 & 0x1f);
    uVar5 = uVar6;
    if ((uVar1 & 0x20) != 0) {
      uVar5 = 0;
    }
    uVar7 = local_28[1] << (uVar1 & 0x1f) | (local_28[0] >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
    if ((uVar1 & 0x20) != 0) {
      uVar7 = uVar6;
    }
    uVar7 = uVar7 ^ 0x100000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    uVar2 = 0x4a - uVar2;
    uVar7 = uVar2 >> 3 & 0xc;
    uVar12 = *(uint *)((int)local_28 + uVar7 + 4);
    uVar10 = uVar2 & 0x1f ^ 0x1f;
    uVar11 = 0x40 - LZCOUNT(~uVar1 & uVar1 - 1);
    if (uVar5 != 0) {
      uVar11 = 0x20 - LZCOUNT(~uVar5 & uVar5 - 1);
    }
    uVar9 = (*(uint *)((int)local_28 + uVar7) >> (uVar2 & 0x1f) | (uVar12 << 1) << uVar10) + 1;
    uVar10 = ((uVar12 >> (uVar2 & 0x1f) | (*(int *)((int)local_28 + uVar7 + 8) << 1) << uVar10) ^
             0x200000) + (uint)(uVar9 == 0);
    uVar7 = uVar10 >> 1;
    iVar3 = 0x40 - LZCOUNT(~uVar8 & uVar8 - 1);
    if (uVar6 != 0) {
      iVar3 = 0x20 - LZCOUNT(~uVar6 & uVar6 - 1);
    }
    uVar6 = iVar3 + 0x40;
    if (uVar5 != 0 || uVar1 != 0) {
      uVar6 = uVar11;
    }
    uVar5 = (uVar9 >> 1 | uVar10 * -0x80000000) & ~(uint)(uVar6 == (uVar2 & 0x7f));
  }
  return (f64)CONCAT44(uVar4 * 0x100000 + uVar7 + 0x3ff00000 | uVar8 & 0x80000000,uVar5);
}

