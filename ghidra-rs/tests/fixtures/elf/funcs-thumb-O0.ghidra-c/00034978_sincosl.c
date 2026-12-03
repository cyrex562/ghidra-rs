
void sincosl(c_longdouble x,c_longdouble *r_sin,c_longdouble *r_cos)

{
  c_longdouble local_20;
  c_longdouble cStack_18;
  
  sincos_f64((f64)x);
  *r_sin = local_20;
  *r_cos = cStack_18;
  return;
}

