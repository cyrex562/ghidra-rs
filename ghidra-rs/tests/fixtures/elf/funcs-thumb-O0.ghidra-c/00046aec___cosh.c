
/* WARNING: Unknown calling convention */

f16 __cosh(f16 x)

{
  u16 uVar1;
  f32 fVar2;
  
  fVar2 = (f32)__aeabi_h2f((u16)x);
  fVar2 = cos_f32(fVar2);
  uVar1 = __aeabi_f2h((u32)fVar2);
  return (f16)(float)(uint)uVar1;
}

