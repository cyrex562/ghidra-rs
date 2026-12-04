
/* geo::Square::~Square() */

void __thiscall geo::Square::~Square(Square *this)

{
  ~Square(this);
  operator_delete(this,0x18);
  return;
}

