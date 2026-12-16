
/* WARNING: Unknown calling convention */

c_longdouble hypotl(c_longdouble x,c_longdouble y)

{
  f64 fVar1;
  
  fVar1 = hypot((f64)x,(f64)y);
  return (c_longdouble)fVar1;
}

