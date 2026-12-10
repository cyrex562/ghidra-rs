
/* geo::Rect::~Rect() */

void __thiscall geo::Rect::~Rect(Rect *this)

{
  ~Rect(this);
  operator_delete(this,0x18);
  return;
}

