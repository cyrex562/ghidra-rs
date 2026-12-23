
/* WARNING: Unknown calling convention */

i32 __fixtfsi(f128 a)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  ulong uVar4;
  ulong uVar5;
  ulong local_20;
  ulong uStack_18;
  
                    /* Unresolved local var: u16 float_bits@[???]
                       Unresolved local var: u16 int_bits@[???]
                       Unresolved local var: u128 implicit_bit@[???]
                       Unresolved local var: u128 sig_mask@[???]
                       Unresolved local var: u128 a_rep@[???]
                       Unresolved local var: i32 exponent@[???]
                       Unresolved local var: u128 significand@[???]
                       Unresolved local var: i32 result@[???] */
  uStack_18 = SUB168((undefined1  [16])a >> 0x40,0);
  uVar3 = SUB162((undefined1  [16])a >> 0x70,0);
  if ((uVar3 & 0x7fff) < 0x3fff) {
    return 0;
  }
  if ((uVar3 & 0x7fff) - 0x401e < 0xffffffe1) {
    return SUB164((undefined1  [16])a >> 0x7f,0) ^ 0x7fffffff;
  }
  uVar4 = uStack_18 & 0xffffffffffff | 0x1000000000000;
  local_20 = SUB168(a,0);
  uVar2 = 0x6f - uVar3;
  uVar5 = (ulong)(uVar2 & 0x7f);
  uVar1 = (uint)(uVar4 >> (uVar5 & 0x3f));
  if ((uVar2 & 0x40) == 0) {
    uVar1 = (uint)((uVar4 << 1) << ((ulong)(uVar3 - 0x70) & 0x3f)) |
            (uint)(local_20 >> (uVar5 & 0x3f));
  }
  uVar2 = -uVar1;
  if (-1 < (long)uStack_18) {
    uVar2 = uVar1;
  }
  return uVar2;
}

