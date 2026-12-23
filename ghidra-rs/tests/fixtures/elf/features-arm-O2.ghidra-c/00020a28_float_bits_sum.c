
undefined4 float_bits_sum(void)

{
  undefined4 extraout_r0;
  undefined4 extraout_r1;
  ulonglong in_d0;
  
  __aeabi_ul2d((ulonglong)((uint)in_d0 & 0xff));
  return SUB84((double)CONCAT44(extraout_r1,extraout_r0) +
               (double)(((ulonglong)((uint)(in_d0 >> 0x20) ^ 0x80000000) << 0x20) +
                       (in_d0 & 0xffffffff)),0);
}

