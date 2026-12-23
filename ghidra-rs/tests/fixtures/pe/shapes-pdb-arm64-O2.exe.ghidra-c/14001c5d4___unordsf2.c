
int __unordsf2(float param_1,float param_2)

{
  return (int)(0x7f800000 < (uint)ABS(param_1) || 0x7f800000 < (uint)ABS(param_2));
}

