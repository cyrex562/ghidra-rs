
/* Pair::~Pair() */

void __thiscall Pair::~Pair(Pair *this)

{
  geo::Circle::~Circle((Circle *)(this + 0x18));
  geo::Rect::~Rect((Rect *)this);
  return;
}

