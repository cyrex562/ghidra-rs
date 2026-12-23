
/* geo::Shape::~Shape() */

void __thiscall geo::Shape::~Shape(Shape *this)

{
  live_count = live_count + -1;
  *(undefined ***)this = &PTR__Shape_000542d8;
  return;
}

