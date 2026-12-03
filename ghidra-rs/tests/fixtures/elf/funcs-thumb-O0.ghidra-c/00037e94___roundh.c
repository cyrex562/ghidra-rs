
/* WARNING: Unknown calling convention */

f16 __roundh(f16 x)

{
  u16 uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  
  fVar2 = (float)__aeabi_h2f((u16)x);
                    /* Unresolved local var: u32 e@[???]
                       Unresolved local var: f32 y@[???]
                       Unresolved local var: f32 f32_toint@[???]
                       Unresolved local var: u32 u@[???]
                       Unresolved local var: f32 x@[???] */
  fVar3 = fVar2;
  if ((uint)ABS(fVar2) >> 0x17 < 0x96) {
    fVar3 = ABS(fVar2);
    if ((uint)ABS(fVar2) >> 0x17 < 0x7e) {
      fVar3 = fVar2 * DAT_00037f4c;
    }
    else {
      fVar4 = (fVar3 + DAT_00037f44 + DAT_00037f48) - fVar3;
      if (fVar4 <= 0.5) {
        fVar3 = fVar3 + fVar4;
        if (fVar4 <= -0.5) {
          fVar3 = fVar3 + 1.0;
        }
      }
      else {
        fVar3 = fVar3 + fVar4 + -1.0;
      }
      if ((int)fVar2 < 0) {
        fVar3 = -fVar3;
      }
    }
  }
  uVar1 = __aeabi_f2h((u32)fVar3);
  return (f16)(float)(uint)uVar1;
}

