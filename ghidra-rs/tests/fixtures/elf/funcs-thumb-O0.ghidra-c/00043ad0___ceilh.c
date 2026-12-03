
/* WARNING: Unknown calling convention */

f16 __ceilh(f16 x)

{
  float fVar1;
  float fVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined2 in_register_00000302;
  
  fVar1 = (float)CONCAT22(in_register_00000302,x);
                    /* Unresolved local var: f16 C@[???]
                       Unresolved local var: u16 u@[???]
                       Unresolved local var: i16 e@[???] */
  uVar3 = ((ushort)x & 0x7fff) >> 10;
  if (uVar3 < 0x19) {
    uVar4 = (uint)(short)x;
    if (uVar3 < 0xf) {
      fVar2 = (float)__aeabi_h2f((u16)x);
      __aeabi_f2h((u32)(fVar2 + DAT_00043bc4));
      if ((int)uVar4 < 0) {
        return (f16)DAT_00043bc8;
      }
      if (uVar4 != 0) {
        fVar1 = 2.15239e-41;
      }
    }
    else {
                    /* Unresolved local var: u16 m@[???] */
      uVar3 = 9 - ((ushort)x >> 10) & 0xf;
      uVar5 = ~(-1 << uVar3);
      if ((uVar5 & uVar4) != 0) {
        fVar1 = (float)__aeabi_h2f((u16)x);
        __aeabi_f2h((u32)(fVar1 + DAT_00043bc4));
        if (-1 < (int)uVar4) {
          uVar4 = uVar4 + uVar5;
        }
        return (f16)(float)(uVar4 & -1 << uVar3);
      }
    }
  }
  return (f16)fVar1;
}

