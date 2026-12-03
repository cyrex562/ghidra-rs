
/* WARNING: Unknown calling convention */

f16 __sqrth(f16 x)

{
  short sVar1;
  u16 uVar2;
  float fVar3;
  uint uVar4;
  uint uVar5;
  uint uVar6;
  float fVar7;
  uint uVar8;
  undefined2 in_register_00000302;
  
  fVar7 = (float)CONCAT22(in_register_00000302,x);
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
      return (f16)fVar7;
    }
    if (x == FLOAT_UNKNOWN) goto LAB_00033b38;
    if (0x7c00 < (ushort)x) {
      return (f16)DAT_00033bb4;
    }
    fVar7 = (float)__aeabi_h2f((u16)x);
    uVar2 = __aeabi_f2h((u32)(fVar7 * DAT_00033bb8));
    fVar7 = (float)(uint)uVar2;
    uVar4 = (uVar2 >> 10) - 10;
  }
  else {
    uVar4 = (uint)((ushort)x >> 10);
  }
  uVar8 = ((uint)fVar7 & 0x7ff) << 4;
  if ((uVar4 & 1) == 0) {
    uVar8 = (int)fVar7 << 5 | 0xffff8000;
  }
  uVar5 = (uint)*(ushort *)(DAT_00033bbc + 0x33a80 + (((uint)fVar7 & 0x7ff) >> 4) * 2);
  uVar6 = (uVar8 & 0xffff) * uVar5 >> 0x10;
  uVar6 = ((0xc000 - (uVar6 * uVar5 >> 0x10) & 0xffff) * uVar6 >> 0x10) - 1 & 0xffff;
  sVar1 = (short)(uVar6 >> 3);
  uVar8 = (int)sVar1 * (int)sVar1 + uVar8 * -0x40 + (uVar6 >> 3);
  fVar7 = (float)(((uVar8 & 0xffff) >> 0xf) + (uVar6 >> 3) & 0x3ff |
                 uVar4 * 0x200 + 0x1e00 & 0xfffffc00);
  uVar4 = uVar8 + (uVar6 >> 3) + 1;
  if ((uVar4 & 0xffff) != 0) {
                    /* Unresolved local var: u16 tiny@[???] */
    fVar3 = (float)__aeabi_h2f(((ushort)uVar4 ^ (ushort)uVar8) & 0x8001 | 1);
    fVar7 = (float)__aeabi_h2f(SUB42(fVar7,0));
    uVar2 = __aeabi_f2h((u32)(fVar7 + fVar3));
    fVar7 = (float)(uint)uVar2;
  }
LAB_00033b38:
  return (f16)fVar7;
}

