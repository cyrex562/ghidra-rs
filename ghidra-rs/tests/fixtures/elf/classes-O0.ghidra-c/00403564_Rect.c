
/* geo::Rect::Rect(int, int, int) */

void __thiscall geo::Rect::Rect(Rect *this,int param_1,int param_2,int param_3)

{
  Shape::Shape((Shape *)this,param_1);
  *(undefined ***)this = &PTR__Rect_00409cc8;
  *(int *)(this + 0xc) = param_2;
  *(int *)(this + 0x10) = param_3;
  return;
}

