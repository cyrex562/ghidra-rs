
u16 __floattihf(i128 a)

{
  bool bVar1;
  ushort uVar2;
  uint uVar3;
  uint uVar4;
  ushort uVar5;
  uint uVar6;
  uint uVar7;
  uint uVar8;
  uint uVar9;
  int iVar10;
  uint uVar11;
  uint uVar12;
  uint local_28 [8];
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
  uVar9 = SUB164((undefined1  [16])a >> 0x60,0);
  uVar8 = SUB164((undefined1  [16])a >> 0x40,0);
  uVar7 = SUB164((undefined1  [16])a >> 0x20,0);
  uVar6 = (uint)a;
  if ((uVar6 == 0 && uVar8 == 0) && (uVar7 == 0 && uVar9 == 0)) {
    return 0;
  }
  bVar1 = (int)uVar9 < 0;
  uVar12 = (uint)(uVar7 != 0);
  if (uVar7 == 0) {
    uVar12 = (uint)(uVar6 != 0);
  }
  local_28[0] = uVar6;
  if (bVar1) {
    local_28[0] = -uVar6;
  }
  local_28[2] = uVar8;
  if (bVar1) {
    local_28[2] = -uVar8 - uVar12;
  }
  local_28[1] = uVar7;
  if (bVar1) {
    local_28[1] = -(uVar7 + (uVar6 != 0));
  }
  local_28[3] = uVar9;
  if (bVar1) {
    local_28[3] = -(uVar9 + (uVar8 != 0) + (uint)(-uVar8 < uVar12));
  }
  iVar10 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    iVar10 = LZCOUNT(local_28[1]);
  }
  uVar12 = LZCOUNT(local_28[2]) + 0x20;
  if (local_28[3] != 0) {
    uVar12 = LZCOUNT(local_28[3]);
  }
  uVar4 = iVar10 + 0x40;
  if (local_28[2] != 0 || local_28[3] != 0) {
    uVar4 = uVar12;
  }
  uVar2 = SUB162((undefined1  [16])a >> 0x7f,0) & 0x8000;
  uVar12 = uVar4 ^ 0x7f;
  if (uVar12 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar5 = (ushort)(local_28[0] << (10 - uVar12 & 0xf)) ^ 0x400;
  }
  else {
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    if (0xf < uVar12) {
      return uVar2 | 0x7c00;
    }
    uVar3 = 0x74 - uVar4;
    uVar11 = uVar3 >> 3 & 0xc;
    uVar12 = 0x40 - LZCOUNT(~uVar7 & uVar7 - 1);
    if (uVar6 != 0) {
      uVar12 = 0x20 - LZCOUNT(~uVar6 & uVar6 - 1);
    }
    iVar10 = 0x40 - LZCOUNT(~uVar9 & uVar9 - 1);
    if (uVar8 != 0) {
      iVar10 = 0x20 - LZCOUNT(~uVar8 & uVar8 - 1);
    }
    uVar8 = iVar10 + 0x40;
    if (uVar6 != 0 || uVar7 != 0) {
      uVar8 = uVar12;
    }
    uVar5 = (ushort)((((*(uint *)((int)local_28 + uVar11) >> (uVar3 & 0x1f) |
                       (*(int *)((int)local_28 + uVar11 + 4) << 1) << (uVar3 & 0x1f ^ 0x1f)) ^ 0x800
                      ) + 1 & 0xfffe) >> 1) & ~(ushort)(uVar8 == (uVar3 & 0x7f));
  }
  return uVar5 + (-0x72 - (short)uVar4) * 0x400 | uVar2;
}

