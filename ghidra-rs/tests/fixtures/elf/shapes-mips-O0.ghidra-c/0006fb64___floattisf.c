
f32 __floattisf(i128 a)

{
  bool bVar1;
  uint uVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  int iVar9;
  uint uVar10;
  uint local_28 [8];
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u32 sign_bit@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u8 exp@[???] */
  uVar8 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar7 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar6 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar5 = (uint)a;
  if ((uVar5 == 0 && uVar7 == 0) && (uVar6 == 0 && uVar8 == 0)) {
    return 0.0;
  }
  bVar1 = (int)uVar8 < 0;
  uVar3 = (uint)(uVar6 != 0);
  if (uVar6 == 0) {
    uVar3 = (uint)(uVar5 != 0);
  }
  local_28[0] = uVar5;
  if (bVar1) {
    local_28[0] = -uVar5;
  }
  local_28[2] = uVar7;
  if (bVar1) {
    local_28[2] = -uVar7 - uVar3;
  }
  local_28[1] = uVar6;
  if (bVar1) {
    local_28[1] = -(uVar6 + (uVar5 != 0));
  }
  local_28[3] = uVar8;
  if (bVar1) {
    local_28[3] = -(uVar8 + (uVar7 != 0) + (uint)(-uVar7 < uVar3));
  }
  iVar9 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    iVar9 = LZCOUNT(local_28[1]);
  }
  uVar3 = LZCOUNT(local_28[2]) + 0x20;
  if (local_28[3] != 0) {
    uVar3 = LZCOUNT(local_28[3]);
  }
  uVar4 = iVar9 + 0x40;
  if (local_28[2] != 0 || local_28[3] != 0) {
    uVar4 = uVar3;
  }
  if ((uVar4 ^ 0x7f) < 0x18) {
    uVar5 = local_28[0] << (0x17 - (uVar4 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    uVar2 = 0x67 - uVar4;
    uVar10 = uVar2 >> 3 & 0xc;
    uVar3 = 0x40 - LZCOUNT(~uVar6 & uVar6 - 1);
    if (uVar5 != 0) {
      uVar3 = 0x20 - LZCOUNT(~uVar5 & uVar5 - 1);
    }
    iVar9 = 0x40 - LZCOUNT(~uVar8 & uVar8 - 1);
    if (uVar7 != 0) {
      iVar9 = 0x20 - LZCOUNT(~uVar7 & uVar7 - 1);
    }
    uVar7 = iVar9 + 0x40;
    if (uVar5 != 0 || uVar6 != 0) {
      uVar7 = uVar3;
    }
    uVar5 = ((*(uint *)((int)local_28 + uVar10) >> (uVar2 & 0x1f) |
             (*(int *)((int)local_28 + uVar10 + 4) << 1) << (uVar2 & 0x1f ^ 0x1f)) ^ 0x1000000) + 1
            >> 1 & ~(uint)(uVar7 == (uVar2 & 0x7f));
  }
  return (f32)(uVar5 + (-uVar4 - 2 & 0xff) * 0x800000 | uVar8 & 0x80000000);
}

