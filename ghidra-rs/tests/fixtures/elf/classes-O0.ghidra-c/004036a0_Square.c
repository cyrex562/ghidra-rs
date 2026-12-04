
/* geo::Square::Square(int, int) */

void __thiscall geo::Square::Square(Square *this,int param_1,int param_2)

{
  Rect::Rect((Rect *)this,param_1,param_2,param_2);
  *(undefined ***)this = &PTR__Square_00409c90;
  *(int *)(this + 0x14) = param_2;
  return;
}

