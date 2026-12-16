
u16 __ceilh(u16 x)

{
  uint uVar1;
  ushort uVar2;
  undefined6 in_register_00000018;
  ulonglong uVar3;
  ushort uVar4;
  ulonglong uVar5;
  
  uVar3 = CONCAT62(in_register_00000018,x);
                    /* Unresolved local var: i16 e@[???]
                       Unresolved local var: f16 C@[???]
                       Unresolved local var: u16 u@[???] */
  uVar5 = (uVar3 & 0xffffffff) >> 10 & 0x1f;
  if (uVar5 < 0x19) {
    if (uVar5 < 0xf) {
                    /* Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 aRep@[DW_OP_reg4(r4)]
                       Unresolved local var: u16 bRep@[???]
                       Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 infRep@[???] */
      if ((short)x < 0) {
        return 0x8000;
      }
      uVar5 = uVar3 & 0xffffffff;
      uVar3 = 0;
      if (uVar5 != 0) {
        uVar3 = 0x3c00;
      }
    }
    else {
                    /* Unresolved local var: u16 m@[???] */
      uVar1 = -1 << (9U - (int)((uVar3 & 0xffffffff) >> 10) & 0xf);
      if ((uVar3 & ~(ulonglong)uVar1) != 0) {
        uVar4 = 0;
        uVar2 = (ushort)uVar1;
        if (-1 < (short)x) {
          uVar4 = ~uVar2;
        }
        return uVar4 + x & uVar2;
      }
    }
  }
  return (u16)uVar3;
}

