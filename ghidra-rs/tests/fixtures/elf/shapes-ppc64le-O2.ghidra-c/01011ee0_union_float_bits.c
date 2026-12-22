
undefined8 union_float_bits(undefined8 param_1)

{
  undefined1 auVar1 [32];
  undefined8 in_vs0;
  undefined1 auVar2 [16];
  
  auVar2._8_8_ = param_1;
  auVar2._0_8_ = in_vs0;
  auVar1._16_16_ = auVar2;
  auVar1._0_16_ = auVar2;
  auVar2 = vsx207_13(auVar1._12_16_);
  auVar2 = vsx207_11(auVar2,auVar2);
  return auVar2._8_8_;
}

