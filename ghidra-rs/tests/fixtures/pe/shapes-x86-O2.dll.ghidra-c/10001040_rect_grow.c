
void __cdecl rect_grow(undefined1 (*param_1) [16],int param_2)

{
  undefined1 auVar1 [16];
  undefined1 auVar2 [12];
  undefined1 auVar3 [16];
  
                    /* 0x1040  31  rect_grow */
  auVar1 = *param_1;
  auVar2._4_8_ = auVar1._8_8_;
  auVar2._0_4_ = auVar1._4_4_ + param_2;
  auVar3._0_8_ = auVar2._0_8_ << 0x20;
  auVar3._8_4_ = auVar1._8_4_ + param_2;
  auVar3._12_4_ = auVar1._12_4_ + param_2;
  *(ulonglong *)*param_1 = CONCAT44(auVar1._4_4_ - param_2,auVar1._0_4_ - param_2);
  *(longlong *)(*param_1 + 8) = auVar3._8_8_;
  return;
}

