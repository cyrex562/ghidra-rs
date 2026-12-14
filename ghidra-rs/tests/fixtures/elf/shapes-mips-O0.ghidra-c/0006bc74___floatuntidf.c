
f64 __floatuntidf(u128 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint local_28 [8];
  
                    /* Unresolved local var: f64 inf@[???]
                       Unresolved local var: u64 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u64 result@[???]
                       Unresolved local var: u8 exp@[???] */
  local_28[3] = SUB164((undefined1  [16])a >> 0x60,0);
  local_28[2] = SUB164((undefined1  [16])a >> 0x40,0);
  local_28[1] = SUB164((undefined1  [16])a >> 0x20,0);
  local_28[0] = (uint)a;
  if ((local_28[0] == 0 && local_28[2] == 0) && (local_28[1] == 0 && local_28[3] == 0)) {
    return 0.0;
  }
  uVar3 = LZCOUNT(local_28[2]) + 0x20;
  if (local_28[3] != 0) {
    uVar3 = LZCOUNT(local_28[3]);
  }
  iVar2 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    iVar2 = LZCOUNT(local_28[1]);
  }
  uVar4 = iVar2 + 0x40;
  if (local_28[2] != 0 || local_28[3] != 0) {
    uVar4 = uVar3;
  }
  uVar3 = uVar4 ^ 0x7f;
  if (uVar3 < 0x35) {
                    /* Unresolved local var: u6 shift_amt@[???] */
    uVar1 = 0x34 - uVar3;
    uVar6 = local_28[0] << (uVar1 & 0x1f);
    uVar4 = uVar6;
    if ((uVar1 & 0x20) != 0) {
      uVar4 = 0;
    }
    uVar5 = local_28[1] << (uVar1 & 0x1f) | (local_28[0] >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
    if ((uVar1 & 0x20) != 0) {
      uVar5 = uVar6;
    }
    uVar5 = uVar5 ^ 0x100000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    uVar4 = 0x4a - uVar4;
    uVar1 = uVar4 >> 3 & 0xc;
    uVar8 = *(uint *)((int)local_28 + uVar1 + 4);
    uVar7 = uVar4 & 0x1f ^ 0x1f;
    uVar6 = (*(uint *)((int)local_28 + uVar1) >> (uVar4 & 0x1f) | (uVar8 << 1) << uVar7) + 1;
    uVar5 = 0x40 - LZCOUNT(~local_28[1] & local_28[1] - 1);
    if (local_28[0] != 0) {
      uVar5 = 0x20 - LZCOUNT(~local_28[0] & local_28[0] - 1);
    }
    uVar1 = ((uVar8 >> (uVar4 & 0x1f) | (*(int *)((int)local_28 + uVar1 + 8) << 1) << uVar7) ^
            0x200000) + (uint)(uVar6 == 0);
    iVar2 = 0x40 - LZCOUNT(~local_28[3] & local_28[3] - 1);
    if (local_28[2] != 0) {
      iVar2 = 0x20 - LZCOUNT(~local_28[2] & local_28[2] - 1);
    }
    uVar7 = iVar2 + 0x40;
    if (local_28[0] != 0 || local_28[1] != 0) {
      uVar7 = uVar5;
    }
    uVar5 = uVar1 >> 1;
    uVar4 = (uVar6 >> 1 | uVar1 * -0x80000000) & ~(uint)(uVar7 == (uVar4 & 0x7f));
  }
  return (f64)CONCAT44(uVar3 * 0x100000 + uVar5 + 0x3ff00000,uVar4);
}

