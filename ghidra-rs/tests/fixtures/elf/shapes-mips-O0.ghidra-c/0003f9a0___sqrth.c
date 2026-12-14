
u16 __sqrth(u16 x)

{
  bool bVar1;
  u16 uVar2;
  uint uVar3;
  uint uVar4;
  uint extraout_v0;
  undefined2 extraout_var;
  uint uVar5;
  uint uVar6;
  undefined2 in_register_00000012;
  f16 in_f12;
  f16 in_f14;
  
  uVar4 = CONCAT22(in_register_00000012,x);
                    /* Unresolved local var: u16 ix@[???]
                       Unresolved local var: u16 top@[???]
                       Unresolved local var: u16 three@[???]
                       Unresolved local var: u16 m@[???]
                       Unresolved local var: u16 s@[???]
                       Unresolved local var: u16 d@[???]
                       Unresolved local var: u16 d1@[???]
                       Unresolved local var: f16 y@[???]
                       Unresolved local var: u16 d2@[???] */
  uVar3 = uVar4 >> 10;
  if (uVar3 - 0x1f < 0xffffffe2) {
    if ((((uVar4 == 0) || (uVar4 == 0x7c00)) || (uVar4 == 0x8000)) ||
       (bVar1 = 0x7c00 < uVar4, uVar4 = 0x7e00, bVar1)) goto LAB_0003faa4;
    uVar2 = __mulhf3(x,0x6400);
    uVar4 = CONCAT22(extraout_var,uVar2);
    uVar3 = (uVar4 >> 10) - 10;
  }
  uVar6 = (uVar4 & 0x7ff) << 4;
  if ((uVar3 & 1) == 0) {
    uVar6 = uVar4 << 5 | 0xffff8000;
  }
  uVar5 = (uVar6 & 0xfff0) * (uint)*(ushort *)(__anon_973085890 + (uVar4 >> 3 & 0xfe)) >> 0x10;
  uVar5 = (((0xc000 - (uVar5 * *(ushort *)(__anon_973085890 + (uVar4 >> 3 & 0xfe)) >> 0x10) & 0xffff
            ) * uVar5 >> 0x10) - 1 & 0xfff8) >> 3;
  uVar6 = uVar5 * uVar5 + uVar6 * -0x40 + uVar5;
  uVar4 = ((uVar6 & 0x8000) >> 0xf) + uVar5 & 0x3ff | uVar3 * 0x200 + 0x1e00 & 0xfffffc00;
  if ((uVar5 + uVar6 + 1 & 0xffff) != 0) {
                    /* Unresolved local var: u16 tiny@[???]
                       Unresolved local var: f16 t@[???] */
    add_f16(in_f12,in_f14);
    uVar4 = extraout_v0;
  }
LAB_0003faa4:
  return (u16)uVar4;
}

