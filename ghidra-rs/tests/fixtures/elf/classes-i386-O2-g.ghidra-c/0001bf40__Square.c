
/* DWARF original prototype: void ~Square(Square * this) */

void __thiscall geo::Square::~Square(Square *this)

{
  Shape::live_count = Shape::live_count + -1;
  operator_delete(this,0x14);
  return;
}

