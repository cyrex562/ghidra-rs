
f32 __floatuntisf(u128 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  uint local_28 [8];
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u128 abs_val@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u8 exp@[???] */
  local_28[3] = SUB164((undefined1  [16])a >> 0x60,0);
  local_28[2] = SUB164((undefined1  [16])a >> 0x40,0);
  local_28[1] = SUB164((undefined1  [16])a >> 0x20,0);
  local_28[0] = (uint)a;
  if ((local_28[0] == 0 && local_28[2] == 0) && (local_28[1] == 0 && local_28[3] == 0)) {
    return 0.0;
  }
  uVar4 = LZCOUNT(local_28[2]) + 0x20;
  if (local_28[3] != 0) {
    uVar4 = LZCOUNT(local_28[3]);
  }
  iVar2 = LZCOUNT(local_28[0]) + 0x20;
  if (local_28[1] != 0) {
    iVar2 = LZCOUNT(local_28[1]);
  }
  uVar3 = iVar2 + 0x40;
  if (local_28[2] != 0 || local_28[3] != 0) {
    uVar3 = uVar4;
  }
  if ((uVar3 ^ 0x7f) < 0x18) {
    uVar4 = local_28[0] << (0x17 - (uVar3 ^ 0x7f) & 0x1f) ^ 0x800000;
  }
  else {
                    /* Unresolved local var: bool exact_tie@[???] */
    local_28[7] = 0;
    local_28[6] = 0;
    local_28[5] = 0;
    local_28[4] = 0;
    uVar1 = 0x67 - uVar3;
    uVar5 = uVar1 >> 3 & 0xc;
    uVar4 = 0x40 - LZCOUNT(~local_28[1] & local_28[1] - 1);
    if (local_28[0] != 0) {
      uVar4 = 0x20 - LZCOUNT(~local_28[0] & local_28[0] - 1);
    }
    iVar2 = 0x40 - LZCOUNT(~local_28[3] & local_28[3] - 1);
    if (local_28[2] != 0) {
      iVar2 = 0x20 - LZCOUNT(~local_28[2] & local_28[2] - 1);
    }
    uVar6 = iVar2 + 0x40;
    if (local_28[0] != 0 || local_28[1] != 0) {
      uVar6 = uVar4;
    }
    uVar4 = ((*(uint *)((int)local_28 + uVar5) >> (uVar1 & 0x1f) |
             (*(int *)((int)local_28 + uVar5 + 4) << 1) << (uVar1 & 0x1f ^ 0x1f)) ^ 0x1000000) + 1
            >> 1 & ~(uint)(uVar6 == (uVar1 & 0x7f));
  }
  return (f32)(uVar4 + (-uVar3 - 2 & 0xff) * 0x800000);
}

