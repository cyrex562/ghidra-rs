
/* WARNING: Unknown calling convention */

f16 __sqrth(f16 x)

{
  short sVar1;
  u16 uVar2;
  float fVar3;
  uint uVar4;
  uint uVar5;
  float fVar6;
  uint uVar7;
  undefined2 in_register_00000302;
  
  fVar6 = (float)CONCAT22(in_register_00000302,x);
                    /* Unresolved local var: u16 ix@[???]
                       Unresolved local var: u16 top@[???]
                       Unresolved local var: u16 three@[???]
                       Unresolved local var: u16 m@[???]
                       Unresolved local var: u16 s@[???]
                       Unresolved local var: u16 d1@[???]
                       Unresolved local var: u16 d2@[???] */
  if (((ushort)x >> 10) - 0x1f < 0xffffffe2) {
    fVar3 = (float)__aeabi_h2f((u16)x);
    if (fVar3 == 0.0) {
      return (f16)fVar6;
    }
    if (x == FLOAT_UNKNOWN) goto LAB_00033b38;
    if (0x7c00 < (ushort)x) {
      return (f16)4.52003e-41;
    }
    fVar6 = (float)__aeabi_h2f((u16)x);
    uVar2 = __aeabi_f2h((u32)(fVar6 * 1024.0));
    fVar6 = (float)(uint)uVar2;
    uVar4 = (uVar2 >> 10) - 10;
  }
  else {
    uVar4 = (uint)((ushort)x >> 10);
  }
  uVar7 = ((uint)fVar6 & 0x7ff) << 4;
  if ((uVar4 & 1) == 0) {
    uVar7 = (int)fVar6 << 5 | 0xffff8000;
  }
  uVar5 = (uVar7 & 0xffff) * (uint)*(ushort *)(__anon_1006639863 + (((uint)fVar6 & 0x7ff) >> 4) * 2)
          >> 0x10;
  uVar5 = ((0xc000 - (uVar5 * *(ushort *)(__anon_1006639863 + (((uint)fVar6 & 0x7ff) >> 4) * 2) >>
                     0x10) & 0xffff) * uVar5 >> 0x10) - 1 & 0xffff;
  sVar1 = (short)(uVar5 >> 3);
  uVar7 = (int)sVar1 * (int)sVar1 + uVar7 * -0x40 + (uVar5 >> 3);
  fVar6 = (float)(((uVar7 & 0xffff) >> 0xf) + (uVar5 >> 3) & 0x3ff |
                 uVar4 * 0x200 + 0x1e00 & 0xfffffc00);
  uVar4 = uVar7 + (uVar5 >> 3) + 1;
  if ((uVar4 & 0xffff) != 0) {
                    /* Unresolved local var: u16 tiny@[???] */
    fVar3 = (float)__aeabi_h2f(((ushort)uVar4 ^ (ushort)uVar7) & 0x8001 | 1);
    fVar6 = (float)__aeabi_h2f(SUB42(fVar6,0));
    uVar2 = __aeabi_f2h((u32)(fVar6 + fVar3));
    fVar6 = (float)(uint)uVar2;
  }
LAB_00033b38:
  return (f16)fVar6;
}

