
void sincosh(f16 x,f16 *r_sin,f16 *r_cos)

{
  f16 fVar1;
  f32 x_00;
  u32 local_20;
  u32 uStack_1c;
  
  x_00 = (f32)__aeabi_h2f((u16)x);
  sincos_f32(x_00);
  fVar1 = (f16)__aeabi_f2h(local_20);
  *r_sin = fVar1;
  fVar1 = (f16)__aeabi_f2h(uStack_1c);
  *r_cos = fVar1;
  return;
}

