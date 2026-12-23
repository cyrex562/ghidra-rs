
/* DWARF original prototype: void ~Rect(Rect * this) */

void __thiscall geo::Rect::~Rect(Rect *this)

{
  Shape::live_count = Shape::live_count + -1;
  operator_delete(this,0x10);
  return;
}

