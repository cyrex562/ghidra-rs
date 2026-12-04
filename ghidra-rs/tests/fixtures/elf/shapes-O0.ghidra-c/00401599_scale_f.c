
undefined8 scale_f(float param_1,int param_2)

{
  undefined1 auVar1 [12];
  
  auVar1._4_8_ = SUB128(ZEXT812(0x3f000000),4);
  auVar1._0_4_ = SUB124(ZEXT812(0x3f000000),0) + (float)param_2 * param_1;
  return auVar1._0_8_;
}

