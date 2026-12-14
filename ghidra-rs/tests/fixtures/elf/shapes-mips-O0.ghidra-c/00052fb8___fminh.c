
u16 __fminh(u16 x,u16 y)

{
  uint uVar1;
  uint *puVar2;
  undefined2 in_register_00000012;
  uint uVar3;
  undefined2 in_register_00000016;
  uint uVar4;
  
  uVar4 = CONCAT22(in_register_00000016,y);
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
  uVar3 = CONCAT22(in_register_00000012,x);
  uVar1 = uVar4;
  if ((x & 0x7fff) < 0x7c01) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???] */
    uVar1 = uVar3;
    if ((y & 0x7fff) < 0x7c01) {
      uVar1 = uVar4 ^ uVar3;
      if (-1 < (short)uVar1) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: f16 infT@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???] */
        if ((y & 0x7fff) == 0 && (x & 0x7fff) == 0) {
          puVar2 = &__anon_973094274;
        }
        else if ((short)(y & x) < 0) {
          if ((short)y < (short)x) {
            puVar2 = &__anon_973094276;
          }
          else {
            puVar2 = &__anon_973094277;
            if (uVar1 == 0) {
              puVar2 = &__anon_973094274;
            }
          }
        }
        else if ((short)x < (short)y) {
          puVar2 = &__anon_973094276;
        }
        else {
          puVar2 = &__anon_973094277;
          if (uVar1 == 0) {
            puVar2 = &__anon_973094274;
          }
        }
        if ((~puVar2[1] & 1 | *puVar2 & 0x80000000) == 0x80000000) {
          uVar4 = uVar3;
        }
        return (u16)uVar4;
      }
      uVar1 = uVar4;
      if ((short)x < 0) {
        uVar1 = uVar3;
      }
    }
  }
  return (u16)uVar1;
}

