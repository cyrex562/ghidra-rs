
u16 __floatuntihf(u128 a)

{
  int iVar1;
  uint uVar2;
  ushort uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint uVar7;
  uint local_28 [8];
  
                    /* Unresolved local var: f16 inf@[???]
                       Unresolved local var: u16 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u16 result@[???]
                       Unresolved local var: u8 exp@[???] */
  local_28[3] = SUB164((undefined1  [16])a >> 0x60,0);
  local_28[2] = SUB164((undefined1  [16])a >> 0x40,0);
  local_28[1] = SUB164((undefined1  [16])a >> 0x20,0);
  local_28[0] = (uint)a;
  if ((local_28[0] == 0 && local_28[2] == 0) && (local_28[1] == 0 && local_28[3] == 0)) {
    return 0;
  }
  uVar4 = LZCOUNT(local_28[2]) + 0x20;
  if (local_28[3] != 0) {
    uVar4 = LZCOUNT(local_28[3]);
  }
  iVar1 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    iVar1 = LZCOUNT(local_28[1]);
  }
  uVar2 = iVar1 + 0x40;
  if (local_28[2] != 0 || local_28[3] != 0) {
    uVar2 = uVar4;
  }
  uVar4 = uVar2 ^ 0x7f;
  if (uVar4 < 0xb) {
                    /* Unresolved local var: u4 shift_amt@[???] */
    uVar3 = (ushort)(local_28[0] << (10 - uVar4 & 0xf)) ^ 0x400;
  }
  else {
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    if (0xf < uVar4) {
      return 0x7c00;
    }
    uVar5 = 0x74 - uVar2;
    uVar4 = 0x40 - LZCOUNT(~local_28[1] & local_28[1] - 1);
    if (local_28[0] != 0) {
      uVar4 = 0x20 - LZCOUNT(~local_28[0] & local_28[0] - 1);
    }
    uVar7 = uVar5 >> 3 & 0xc;
    iVar1 = 0x40 - LZCOUNT(~local_28[3] & local_28[3] - 1);
    if (local_28[2] != 0) {
      iVar1 = 0x20 - LZCOUNT(~local_28[2] & local_28[2] - 1);
    }
    uVar6 = iVar1 + 0x40;
    if (local_28[0] != 0 || local_28[1] != 0) {
      uVar6 = uVar4;
    }
    uVar3 = (ushort)((((*(uint *)((int)local_28 + uVar7) >> (uVar5 & 0x1f) |
                       (*(int *)((int)local_28 + uVar7 + 4) << 1) << (uVar5 & 0x1f ^ 0x1f)) ^ 0x800)
                      + 1 & 0xfffe) >> 1) & ~(ushort)(uVar6 == (uVar5 & 0x7f));
  }
  return uVar3 + (-0x72 - (short)uVar2) * 0x400;
}

