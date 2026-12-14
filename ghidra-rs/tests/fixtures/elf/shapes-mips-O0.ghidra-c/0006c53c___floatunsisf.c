
f32 __floatunsisf(u32 a)

{
  f32 fVar1;
  uint uVar2;
  uint uVar3;
  
                    /* Unresolved local var: f32 inf@[???]
                       Unresolved local var: u32 implicit_bit@[???]
                       Unresolved local var: u32 abs_val@[???]
                       Unresolved local var: u32 result@[???]
                       Unresolved local var: u6 exp@[???] */
  if (a == 0) {
    fVar1 = 0.0;
  }
  else {
    uVar2 = LZCOUNT(a) ^ 0x1f;
    if (uVar2 < 0x18) {
      uVar3 = a << (0x17 - uVar2 & 0x1f) ^ 0x800000;
    }
    else {
                    /* Unresolved local var: u5 shift_amt@[???]
                       Unresolved local var: bool exact_tie@[???] */
      uVar3 = 7 - LZCOUNT(a);
      uVar3 = (a >> (uVar3 & 0x1f) ^ 0x1000000) + 1 >> 1 &
              ~(uint)(0x20U - LZCOUNT(~a & a - 1) == (uVar3 & 0x1f));
    }
    fVar1 = (f32)(uVar2 * 0x800000 + uVar3 + 0x3f800000);
  }
  return fVar1;
}

