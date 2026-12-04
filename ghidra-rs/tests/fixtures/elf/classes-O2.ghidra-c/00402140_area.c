
/* geo::Rect::area() const */

int __thiscall geo::Rect::area(Rect *this)

{
  return *(int *)(this + 0xc) * *(int *)(this + 0x10);
}

