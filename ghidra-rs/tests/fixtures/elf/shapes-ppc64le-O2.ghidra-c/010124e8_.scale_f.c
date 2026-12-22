
/* WARNING: Globals starting with '_' overlap smaller symbols at the same address */

undefined8 _scale_f(undefined8 param_1,undefined8 param_2,int param_3)

{
  undefined8 in_vs0;
  undefined1 auVar1 [16];
  undefined8 in_vs1;
  undefined1 auVar2 [16];
  
                    /* local function entry for global function scale_f at {@address 010124e0} */
  auVar2._8_8_ = (long)param_3;
  auVar2._0_8_ = in_vs0;
  auVar2 = vsx207_14(auVar2);
  auVar1._8_8_ = param_1;
  auVar1._0_8_ = in_vs1;
  auVar1 = vsx207_17(auVar1,auVar2);
  return auVar1._8_8_;
}

