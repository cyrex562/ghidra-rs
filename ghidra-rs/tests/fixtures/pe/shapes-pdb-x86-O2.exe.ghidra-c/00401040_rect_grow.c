
void __cdecl rect_grow(rect *param_1,int param_2)

{
  rect rVar1;
  undefined1 auVar2 [12];
  undefined1 auVar3 [16];
  point pVar4;
  
  rVar1 = *param_1;
  pVar4.x = rVar1.lo.x - param_2;
  pVar4.y = rVar1.lo.y - param_2;
  auVar2._4_4_ = rVar1.hi.x;
  auVar2._8_4_ = rVar1.hi.y;
  auVar2._0_4_ = rVar1.lo.y + param_2;
  auVar3._0_8_ = auVar2._0_8_ << 0x20;
  auVar3._8_4_ = rVar1.hi.x + param_2;
  auVar3._12_4_ = rVar1.hi.y + param_2;
  param_1->lo = pVar4;
  param_1->hi = auVar3._8_8_;
  return;
}

