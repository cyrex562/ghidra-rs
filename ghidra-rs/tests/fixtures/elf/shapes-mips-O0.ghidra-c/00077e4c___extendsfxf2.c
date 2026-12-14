
void __extendsfxf2(f32 a)

{
  uint uVar1;
  uint uVar2;
  ushort uVar3;
  ushort uVar4;
  uint uVar5;
  uint uVar6;
  uint *in_a0;
  uint in_a1;
  uint uVar7;
  
                    /* Unresolved local var: u32 a@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u32 a_abs@[???]
                       Unresolved local var: u16 sign@[???] */
  uVar1 = in_a1 & 0x7fffffff;
  if (uVar1 - 0x800000 >> 0x18 < 0x7f) {
    uVar5 = 0;
    uVar7 = in_a1 << 8 | 0x80000000;
    uVar3 = (ushort)(uVar1 >> 0x17) + 0x3f80;
  }
  else if (uVar1 >> 0x17 < 0xff) {
    if (uVar1 == 0) {
      uVar5 = 0;
      uVar7 = 0;
      uVar3 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      uVar7 = LZCOUNT(uVar1) + 0x38U & 0x3f;
      uVar2 = uVar7 + 0x28;
      uVar3 = (ushort)(uVar1 >> (0x17 - uVar7 & 0x1f)) ^ 1 | 0x3f81U - (short)uVar7;
      uVar6 = uVar1 << (uVar2 & 0x1f);
      uVar5 = uVar6;
      uVar7 = (uVar1 >> 1) >> ((uVar2 ^ 0x1f) & 0x1f);
      if ((uVar2 & 0x20) != 0) {
        uVar5 = 0;
        uVar7 = uVar6;
      }
      uVar7 = uVar7 | 0x80000000;
    }
  }
  else {
    uVar5 = 0;
    uVar7 = in_a1 << 8 | 0x80000000;
    uVar3 = 0x7fff;
  }
  *in_a0 = uVar5;
  uVar4 = 0x8000;
  in_a0[1] = uVar7;
  if (-1 < (int)in_a1) {
    uVar4 = 0;
  }
  *(ushort *)(in_a0 + 2) = uVar3 | uVar4;
  return;
}

