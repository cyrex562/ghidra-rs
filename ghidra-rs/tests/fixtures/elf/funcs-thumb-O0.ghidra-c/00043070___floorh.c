
/* WARNING: Unknown calling convention */

f16 __floorh(f16 x)

{
  float fVar1;
  float fVar2;
  uint uVar3;
  uint uVar4;
  uint uVar5;
  undefined2 in_register_00000302;
  u16 local_1e;
  u16 *local_1c;
  
                    /* Unresolved local var: f16 C@[???]
                       Unresolved local var: u16 u@[???]
                       Unresolved local var: i16 e@[???] */
  uVar3 = ((ushort)x & 0x7fff) >> 10;
  if (uVar3 < 0x19) {
    uVar4 = (uint)(short)x;
    if (uVar3 < 0xf) {
      fVar1 = (float)__aeabi_h2f((u16)x);
      local_1e = __aeabi_f2h((u32)(fVar1 + DAT_00043184));
      local_1c = &local_1e;
      if (-1 < (int)uVar4) {
        return (f16)DAT_00043188;
      }
      fVar2 = (float)__aeabi_h2f((u16)x);
      fVar1 = -NAN;
      if (fVar2 == 0.0) {
        fVar1 = (float)CONCAT22(in_register_00000302,x);
      }
      return (f16)fVar1;
    }
                    /* Unresolved local var: u16 m@[???] */
    uVar3 = 9 - ((ushort)x >> 10) & 0xf;
    uVar5 = ~(-1 << uVar3);
    if ((uVar5 & uVar4) != 0) {
      fVar1 = (float)__aeabi_h2f((u16)x);
      __aeabi_f2h((u32)(fVar1 + DAT_00043184));
      if ((int)uVar4 < 0) {
        uVar4 = uVar4 + uVar5;
      }
      return (f16)(float)(uVar4 & -1 << uVar3);
    }
  }
  return (f16)(float)CONCAT22(in_register_00000302,x);
}

