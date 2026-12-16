
/* WARNING: Unknown calling convention */

c_long lround(f64 x)

{
  round(x);
  return (int)(double)x;
}

