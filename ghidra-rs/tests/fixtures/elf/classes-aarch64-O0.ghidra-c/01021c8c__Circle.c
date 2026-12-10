
/* geo::Circle::~Circle() */

void __thiscall geo::Circle::~Circle(Circle *this)

{
  ~Circle(this);
  operator_delete(this,0x10);
  return;
}

