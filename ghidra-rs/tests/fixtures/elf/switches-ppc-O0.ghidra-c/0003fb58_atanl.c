
/* WARNING: Unknown calling convention */

c_longdouble atanl(c_longdouble x)

{
  f64 fVar1;
  
  fVar1 = atan((f64)x);
  return (c_longdouble)fVar1;
}

