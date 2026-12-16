
/* WARNING: Unknown calling convention */

c_long lroundf(f32 x)

{
  undefined4 in_f1;
  
  roundf(x);
  return (int)(double)CONCAT44(x,in_f1);
}

