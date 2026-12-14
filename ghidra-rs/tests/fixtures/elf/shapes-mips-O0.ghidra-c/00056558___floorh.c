
u16 __floorh(u16 x)

{
  uint uVar1;
  uint uVar2;
  undefined2 in_register_00000012;
  uint uVar3;
  uint uVar4;
  
  uVar3 = CONCAT22(in_register_00000012,x);
                    /* Unresolved local var: f16 C@[???]
                       Unresolved local var: u16 u@[???]
                       Unresolved local var: i16 e@[???] */
  uVar1 = (x & 0x7fff) >> 10;
  uVar2 = uVar3;
  if (uVar1 < 0x19) {
    if (uVar1 < 0xf) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 bRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 infRep@[???] */
      uVar2 = 0;
      if (((short)x < 0) && (uVar2 = 0xffffbc00, (x & 0x7fff) == 0)) {
        uVar2 = uVar3;
      }
    }
    else {
                    /* Unresolved local var: u16 m@[???] */
      uVar1 = -1 << (9 - (uVar3 >> 10) & 0xf);
      uVar4 = ~uVar1;
      if ((uVar3 & uVar4) != 0) {
        uVar2 = ((uint)(int)(short)x >> 0xf & uVar4) + uVar3 & uVar1;
      }
    }
  }
  return (u16)uVar2;
}

