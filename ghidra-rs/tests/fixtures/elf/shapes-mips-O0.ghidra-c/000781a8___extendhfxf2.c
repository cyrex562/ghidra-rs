
void __extendhfxf2(u16 a)

{
  uint uVar1;
  uint uVar2;
  uint uVar3;
  ushort uVar4;
  undefined2 in_register_00000012;
  uint *puVar5;
  uint in_a1;
  uint uVar6;
  uint uVar7;
  
  puVar5 = (uint *)CONCAT22(in_register_00000012,a);
                    /* Unresolved local var: u16 a@[DW_OP_reg5(a1)]
                       Unresolved local var: math.F80 dst@[???]
                       Unresolved local var: u16 sign@[???]
                       Unresolved local var: u16 a_abs@[???] */
  uVar6 = in_a1 & 0x7fff;
  if ((uVar6 - 0x400 & 0xffff) < 0x7800) {
    uVar7 = in_a1 << 0x15 | 0x80000000;
    uVar2 = 0;
    uVar4 = (short)(uVar6 >> 10) + 0x3ff0;
  }
  else if (uVar6 < 0x7c00) {
    if (uVar6 == 0) {
      uVar2 = 0;
      uVar7 = 0;
      uVar4 = 0;
    }
    else {
                    /* Unresolved local var: u16 scale@[???] */
      uVar7 = LZCOUNT(uVar6 << 0x10) + 0x1bU & 0x1f;
      uVar1 = uVar7 + 0x35;
      uVar4 = (ushort)(uVar6 >> (10 - uVar7 & 0x1f)) ^ 1 | 0x3ff1U - (short)uVar7;
      uVar3 = uVar6 << (uVar1 & 0x1f);
      uVar2 = uVar3;
      uVar7 = (uVar6 >> 1) >> ((uVar1 & 0x3f ^ 0x1f) & 0x1f);
      if ((uVar1 & 0x20) != 0) {
        uVar2 = 0;
        uVar7 = uVar3;
      }
      uVar7 = uVar7 | 0x80000000;
    }
  }
  else {
    uVar4 = 0x7fff;
    uVar7 = in_a1 << 0x15 | 0x80000000;
    uVar2 = 0;
  }
  *puVar5 = uVar2;
  puVar5[1] = uVar7;
  *(ushort *)(puVar5 + 2) = uVar4 | (ushort)in_a1 & 0x8000;
  return;
}

