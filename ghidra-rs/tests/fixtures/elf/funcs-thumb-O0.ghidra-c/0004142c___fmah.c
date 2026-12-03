
f16 __fmah(f16 x,f16 y,f16 z)

{
  u16 uVar1;
  float fVar2;
  float fVar3;
  float fVar4;
  
                    /* Unresolved local var: f64 xy_z@[???]
                       Unresolved local var: u64 u@[???]
                       Unresolved local var: u64 e@[???] */
  fVar2 = (float)__aeabi_h2f((u16)x);
  fVar3 = (float)__aeabi_h2f((u16)y);
  fVar4 = (float)__aeabi_h2f((u16)z);
  uVar1 = __aeabi_f2h((u32)(fVar4 + fVar2 * fVar3));
  return (f16)(float)(uint)uVar1;
}

