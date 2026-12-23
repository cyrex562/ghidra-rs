
u16 __floorh(u16 x)

{
  uint uVar1;
  ushort uVar2;
  undefined6 in_register_00000018;
  ulonglong uVar3;
  ulonglong uVar4;
  
  uVar3 = CONCAT62(in_register_00000018,x);
                    /* Unresolved local var: i16 e@[???]
                       Unresolved local var: f16 C@[???]
                       Unresolved local var: u16 u@[???] */
  uVar4 = (uVar3 & 0xffffffff) >> 10 & 0x1f;
  if (uVar4 < 0x19) {
    if (uVar4 < 0xf) {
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
      if (-1 < (short)x) {
        return 0;
      }
      if ((x & 0x7fff) != 0) {
        uVar3 = 0xffffffffffffbc00;
      }
    }
    else {
                    /* Unresolved local var: u16 m@[???] */
      uVar1 = -1 << (9U - (int)((uVar3 & 0xffffffff) >> 10) & 0xf);
      if ((uVar3 & ~(ulonglong)uVar1) != 0) {
        uVar2 = (ushort)uVar1;
                    /* Unresolved local var: u16 aAbs@[???]
                       Unresolved local var: u16 bAbs@[???]
                       Unresolved local var: u16 infRep@[???]
                       Unresolved local var: u16 bits@[???]
                       Unresolved local var: u16 typeWidth@[???]
                       Unresolved local var: u16 signBit@[???]
                       Unresolved local var: u16 integerBit@[???]
                       Unresolved local var: u16 quietBit@[???]
                       Unresolved local var: u16 significandMask@[???]
                       Unresolved local var: u16 absMask@[???]
                       Unresolved local var: u16 qnanRep@[???]
                       Unresolved local var: u16 aRep@[???]
                       Unresolved local var: u16 bRep@[???] */
        return ((ushort)(((longlong)(short)x & 0xffffffffU) >> 0xf) & ~uVar2) + x & uVar2;
      }
    }
  }
  return (u16)uVar3;
}

