
f16 __divhf3(f16 a,f16 b)

{
  u16 uVar1;
  f32 fVar2;
  f32 b_00;
  
  fVar2 = (f32)__aeabi_h2f((u16)a);
  b_00 = (f32)__aeabi_h2f((u16)b);
  fVar2 = div_f32(fVar2,b_00);
  uVar1 = __aeabi_f2h((u32)fVar2);
  return (f16)(float)(uint)uVar1;
}

