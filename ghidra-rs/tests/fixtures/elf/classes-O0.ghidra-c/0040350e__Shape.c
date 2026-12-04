
/* geo::Shape::~Shape() */

void __thiscall geo::Shape::~Shape(Shape *this)

{
  ~Shape(this);
  operator_delete(this,0x10);
  return;
}

