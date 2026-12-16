
void sincosf(f32 x,f32 *r_sin,f32 *r_cos)

{
  f32 in_register_00004010;
  undefined4 local_14;
  f32 local_10;
  
  sincos_f32(in_register_00004010);
  *(undefined4 *)x = local_14;
  *r_sin = local_10;
  return;
}

