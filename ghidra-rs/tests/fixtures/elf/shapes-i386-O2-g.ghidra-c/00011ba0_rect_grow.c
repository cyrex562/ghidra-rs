
/* WARNING: Unknown calling convention */

void rect_grow(rect *r,int by)

{
  rect rVar1;
  undefined1 auVar2 [12];
  undefined1 auVar3 [16];
  point pVar4;
  
  rVar1 = *r;
  pVar4.x = rVar1.lo.x - by;
  pVar4.y = rVar1.lo.y - by;
  auVar2._4_4_ = rVar1.hi.x;
  auVar2._8_4_ = rVar1.hi.y;
  auVar2._0_4_ = rVar1.lo.y + by;
  auVar3._0_8_ = auVar2._0_8_ << 0x20;
  auVar3._8_4_ = rVar1.hi.x + by;
  auVar3._12_4_ = rVar1.hi.y + by;
  r->lo = pVar4;
  r->hi = auVar3._8_8_;
  return;
}

