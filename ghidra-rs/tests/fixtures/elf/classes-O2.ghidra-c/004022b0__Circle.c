
/* geo::Circle::~Circle() */

void __thiscall geo::Circle::~Circle(Circle *this)

{
  Shape::live_count = Shape::live_count + -1;
  operator_delete(this,0x10);
  return;
}

