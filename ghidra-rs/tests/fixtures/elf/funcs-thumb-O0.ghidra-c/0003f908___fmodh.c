
f16 __fmodh(f16 a,f16 b)

{
  u16 uVar1;
  f32 fVar2;
  f32 y;
  
  fVar2 = (f32)__aeabi_h2f((u16)a);
  y = (f32)__aeabi_h2f((u16)b);
  fVar2 = fmod_f32(fVar2,y);
  uVar1 = __aeabi_f2h((u32)fVar2);
  return (f16)(float)(uint)uVar1;
}

