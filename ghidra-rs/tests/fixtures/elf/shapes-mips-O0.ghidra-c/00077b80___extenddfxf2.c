
void __extenddfxf2(f64 a)

{
  uint uVar1;
  int iVar2;
  uint uVar3;
  ushort uVar4;
  ushort uVar5;
  uint *in_a0;
  uint in_a2;
  uint uVar6;
  uint uVar7;
  uint in_a3;
  uint uVar8;
  uint uVar9;
  uint uVar10;
  
                    /* Unresolved local var: u16 sign@[???]
                       Unresolved local var: u64 a@[???]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u64 a_abs@[???] */
  uVar1 = in_a3 & 0x7fffffff;
  if (uVar1 - 0x100000 >> 0x15 < 0x3ff) {
    uVar8 = in_a3 << 0xb | in_a2 >> 0x15 | 0x80000000;
    uVar6 = in_a2 << 0xb;
    uVar5 = (ushort)(uVar1 >> 0x14) + 0x3c00;
  }
  else if (uVar1 >> 0x14 < 0x7ff) {
    if (in_a2 == 0 && uVar1 == 0) {
      uVar6 = 0;
      uVar8 = 0;
      uVar5 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      iVar2 = LZCOUNT(in_a2) + 0x20;
      if (uVar1 != 0) {
        iVar2 = LZCOUNT(uVar1);
      }
      uVar3 = iVar2 + 0x75U & 0x7f;
      uVar9 = uVar3 + 0xb;
      uVar10 = 0x34 - uVar3;
      uVar7 = in_a2 << (uVar9 & 0x1f);
      uVar6 = uVar7;
      uVar8 = uVar1 << (uVar9 & 0x1f) | (in_a2 >> 1) >> ((uVar9 ^ 0x1f) & 0x1f);
      if ((uVar9 & 0x20) != 0) {
        uVar6 = 0;
        uVar8 = uVar7;
      }
      uVar8 = uVar8 | 0x80000000;
      uVar5 = (ushort)((in_a3 << 1) << ((uVar10 & 0xffff ^ 0x1f) & 0x1f)) |
              (ushort)(in_a2 >> (uVar10 & 0x1f));
      if ((uVar10 & 0x20) != 0) {
        uVar5 = (ushort)(uVar1 >> (uVar10 & 0x1f));
      }
      uVar5 = uVar5 ^ 1 | 0x3c01U - (short)uVar3;
    }
  }
  else {
    uVar6 = in_a2 << 0xb;
    uVar8 = in_a3 << 0xb | in_a2 >> 0x15 | 0x80000000;
    uVar5 = 0x7fff;
  }
  uVar4 = 0x8000;
  *in_a0 = uVar6;
  in_a0[1] = uVar8;
  if (-1 < (int)in_a3) {
    uVar4 = 0;
  }
  *(ushort *)(in_a0 + 2) = uVar5 | uVar4;
  return;
}

