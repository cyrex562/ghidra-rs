
/* geo::Circle::Circle(int, int) */

void __thiscall geo::Circle::Circle(Circle *this,int param_1,int param_2)

{
  Shape::Shape((Shape *)this,param_1);
  *(undefined ***)this = &PTR__Circle_00409c58;
  *(int *)(this + 0xc) = param_2;
  return;
}

