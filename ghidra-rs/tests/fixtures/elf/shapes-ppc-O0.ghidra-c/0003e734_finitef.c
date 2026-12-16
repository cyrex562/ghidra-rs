
/* WARNING: Unknown calling convention */

c_int finitef(f32 x)

{
  undefined4 in_f1;
  
                    /* Unresolved local var: u32 remove_sign@[???] */
  return (c_int)(((uint)(float)(double)CONCAT44(x,in_f1) >> 0x17 & 0xff) < 0xff);
}

